package machinestream

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	telemetryClockSkew  = 5 * time.Minute
	telemetryMaxBytes   = uint64(1) << 50
	telemetryMaxSample  = 512
	telemetryMaxHealth  = 16
	maxHealthFeatures   = policy.MaxWorkerFeatures
	telemetryCapability = "telemetry_v1"
)

// saveCapabilities stores only the bounded, known strings advertised by the
// authenticated agent. It is diagnostic metadata, not authorization to deploy
// a module; every release remains independently authorized.
func (s *Service) saveCapabilities(ctx context.Context, c *session, reported []string) error {
	known := make([]string, 0, 5)
	for _, capability := range []string{policy.CDNCapability, "proxy_forward_v1", "singbox_v1", policy.SingBox114Capability, "routing_bird_v1", "host_network_v1", "link_probe", "security_v1", telemetryCapability} {
		if slices.Contains(reported, capability) {
			known = append(known, capability)
		}
	}
	raw, err := json.Marshal(known)
	if err != nil {
		return err
	}
	return s.active(ctx, c, false, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE machines SET capabilities=? WHERE id=?", raw, c.machine)
		return err
	})
}

// A cache update may replace the CDN row only. Older health-only
// messages without counters are still acknowledged without writing data.
func cacheUpdate(msg *pb.Telemetry) bool {
	return msg.Inventory == nil && msg.Resources == nil && len(msg.Health) == 1 && msg.Health[0].GetCdnCache() != nil
}

// ReportTelemetry binds a sample to the authenticated machine and its current
// control lease. Inventory is retained once per machine; time series are bounded
// and deduplicated by sequence or identical sample time.
func (s *Service) ReportTelemetry(ctx context.Context, machine, cert []byte, msg *pb.Telemetry) (uint64, error) {
	if len(machine) != 16 || len(cert) != 32 || msg == nil {
		return 0, errInvalidTelemetry
	}
	if err := validateTelemetry(msg); err != nil {
		return 0, errInvalidTelemetry
	}
	if msg.Inventory == nil && msg.Resources == nil && !cacheUpdate(msg) {
		// Existing health-only clients remain readable without creating an
		// inventory row from missing data.
		return msg.Sequence, nil
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return 0, errTelemetryUnavailable
	}
	defer tx.Rollback()
	// The independent telemetry RPC has no in-memory Connect session. Lock
	// the machine first, then apply the same owner, credential and time checks
	// as the control stream. Samples never extend the lease.
	c := &session{machine: machine, cert: cert, wire: msg.Session}
	err = tx.QueryRowContext(ctx, `SELECT org_id,auth_epoch FROM machines
 WHERE id=? AND session_epoch=? FOR UPDATE`, machine, msg.Session.Epoch).Scan(&c.org, &c.authEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errIdentity
	}
	if err != nil {
		return 0, errTelemetryUnavailable
	}
	var seen uint64
	err = s.withLockedSession(ctx, tx, c, false, func(tx *sql.Tx) error {
		var saveErr error
		seen, saveErr = persistTelemetry(ctx, tx, machine, msg)
		return saveErr
	})
	switch {
	case errors.Is(err, errStale), errors.Is(err, errExpired):
		return 0, errIdentity
	case errors.Is(err, errInvalidTelemetry):
		return 0, errInvalidTelemetry
	case err != nil:
		return 0, errTelemetryUnavailable
	}
	if err := tx.Commit(); err != nil {
		return 0, errTelemetryUnavailable
	}
	return seen, nil
}

func persistTelemetry(ctx context.Context, tx *sql.Tx, machine []byte, msg *pb.Telemetry) (uint64, error) {
	var oldBoot []byte
	var oldSequence uint64
	var oldSampledText string
	err := tx.QueryRowContext(ctx, `SELECT boot_id,sequence, DATE_FORMAT(sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM machine_inventory WHERE machine_id=? FOR UPDATE`, machine).Scan(&oldBoot, &oldSequence, &oldSampledText)
	if err == nil && len(oldBoot) == len(msg.BootId) && string(oldBoot) == string(msg.BootId) && msg.Sequence <= oldSequence {
		return oldSequence, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	inv, res := msg.Inventory, msg.Resources
	sampled := time.UnixMilli(msg.SampledAtUnixMs).UTC()
	var oldSampled time.Time
	if oldSampledText != "" {
		oldSampled, err = time.Parse(time.RFC3339Nano, oldSampledText)
		if err != nil {
			return 0, err
		}
	}
	if len(oldBoot) == len(msg.BootId) && string(oldBoot) == string(msg.BootId) && !sampled.After(oldSampled) {
		return 0, errInvalidTelemetry
	}
	if cacheUpdate(msg) {
		// The first sample for this boot must establish the inventory.
		// Keep its timestamp and all other worker observations unchanged.
		if string(oldBoot) != string(msg.BootId) {
			return 0, errInvalidTelemetry
		}
		if _, err = tx.ExecContext(ctx, "UPDATE machine_inventory SET sequence=? WHERE machine_id=?", msg.Sequence, machine); err != nil {
			return 0, err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM machine_worker_health WHERE machine_id=? AND module=3", machine); err != nil {
			return 0, err
		}
		return msg.Sequence, insertWorkerHealth(ctx, tx, machine, msg.Health)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_inventory
 (machine_id,boot_id,sequence,agent_version,hostname,os,arch,logical_cpus,cpu_model,
  memory_total_bytes,disk_total_bytes,sampled_at,received_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6))
 ON DUPLICATE KEY UPDATE boot_id=VALUES(boot_id),sequence=VALUES(sequence),
 agent_version=VALUES(agent_version),hostname=VALUES(hostname),os=VALUES(os),arch=VALUES(arch),
 logical_cpus=VALUES(logical_cpus),cpu_model=VALUES(cpu_model),
 memory_total_bytes=VALUES(memory_total_bytes),disk_total_bytes=VALUES(disk_total_bytes),
 sampled_at=VALUES(sampled_at),received_at=VALUES(received_at)`,
		machine, msg.BootId, msg.Sequence, inv.AgentVersion, inv.Hostname, inv.Os, inv.Arch,
		inv.LogicalCpus, inv.CpuModel, inv.MemoryTotalBytes, inv.DiskTotalBytes, sampled)
	if err != nil {
		return 0, err
	}
	if err := persistNetwork(ctx, tx, machine, msg.Session.GetEpoch(), inv.Network); err != nil {
		return 0, err
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO capacity_samples
 (id,machine_id,sampled_at,cpu_millis,ram_bytes,disk_bytes,open_fds)
 VALUES(?,?,?,?,?,?,?)
 ON DUPLICATE KEY UPDATE cpu_millis=VALUES(cpu_millis),ram_bytes=VALUES(ram_bytes),
 disk_bytes=VALUES(disk_bytes),open_fds=VALUES(open_fds)`, id, machine, sampled,
		res.CpuMillis, res.MemoryUsedBytes, res.DiskUsedBytes, res.OpenFds)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM capacity_samples
 WHERE machine_id=? AND sampled_at < (
   SELECT cutoff FROM (
     SELECT sampled_at AS cutoff FROM capacity_samples
     WHERE machine_id=? ORDER BY sampled_at DESC LIMIT 1 OFFSET ?
   ) old_samples
 )`, machine, machine, telemetryMaxSample-1)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM machine_worker_health WHERE machine_id=?", machine); err != nil {
		return 0, err
	}
	if err := insertWorkerHealth(ctx, tx, machine, msg.Health); err != nil {
		return 0, err
	}
	return msg.Sequence, nil
}

var (
	errInvalidTelemetry     = status.Error(codes.InvalidArgument, "invalid telemetry")
	errTelemetryUnavailable = status.Error(codes.Unavailable, "telemetry unavailable")
)

func validateTelemetry(msg *pb.Telemetry) error {
	if len(msg.BootId) != 16 || msg.Sequence == 0 || msg.SampledAtUnixMs <= 0 ||
		len(msg.Health) > telemetryMaxHealth || len(msg.ProtoReflect().GetUnknown()) != 0 {
		return errInvalidTelemetry
	}
	now := time.Now()
	sampled := time.UnixMilli(msg.SampledAtUnixMs)
	if sampled.Before(now.Add(-telemetryClockSkew)) || sampled.After(now.Add(telemetryClockSkew)) {
		return errInvalidTelemetry
	}
	seen := make(map[pb.Module]bool)
	for _, h := range msg.Health {
		if err := validateHealth(h, now, seen); err != nil {
			return err
		}
	}
	if msg.Inventory == nil && msg.Resources == nil && !cacheUpdate(msg) {
		return nil
	}
	if msg.Session == nil || len(msg.Session.SessionId) != 16 || msg.Session.Epoch == 0 || len(msg.Session.ProtoReflect().GetUnknown()) != 0 {
		return errInvalidTelemetry
	}
	if cacheUpdate(msg) {
		return nil
	}
	if msg.Inventory == nil || msg.Resources == nil {
		return errInvalidTelemetry
	}
	inv, res := msg.Inventory, msg.Resources
	if !validNetwork(inv.Network) || !validTelemetryText(inv.Hostname, 253, true) || !validTelemetryText(inv.Os, 64, true) ||
		!validTelemetryText(inv.Arch, 64, true) || !validTelemetryText(inv.AgentVersion, 128, true) ||
		!validTelemetryText(inv.CpuModel, 255, true) || inv.LogicalCpus == 0 || inv.LogicalCpus > 4096 ||
		inv.MemoryTotalBytes > telemetryMaxBytes || inv.DiskTotalBytes > telemetryMaxBytes ||
		res.MemoryUsedBytes > telemetryMaxBytes || res.MemoryAvailableBytes > telemetryMaxBytes ||
		res.DiskUsedBytes > telemetryMaxBytes || res.DiskAvailableBytes > telemetryMaxBytes {
		return errInvalidTelemetry
	}
	if res.CpuMillis > uint64(inv.LogicalCpus)*1000 || res.OpenFds > 100_000_000 ||
		res.Load1Milli > 1_000_000 || res.Load5Milli > 1_000_000 || res.Load15Milli > 1_000_000 {
		return errInvalidTelemetry
	}
	if inv.MemoryTotalBytes == 0 && (res.MemoryUsedBytes != 0 || res.MemoryAvailableBytes != 0) ||
		inv.MemoryTotalBytes > 0 && (res.MemoryUsedBytes > inv.MemoryTotalBytes || res.MemoryAvailableBytes > inv.MemoryTotalBytes ||
			res.MemoryUsedBytes+res.MemoryAvailableBytes > inv.MemoryTotalBytes) ||
		inv.DiskTotalBytes == 0 && (res.DiskUsedBytes != 0 || res.DiskAvailableBytes != 0) ||
		inv.DiskTotalBytes > 0 && (res.DiskUsedBytes > inv.DiskTotalBytes || res.DiskAvailableBytes > inv.DiskTotalBytes ||
			res.DiskUsedBytes+res.DiskAvailableBytes > inv.DiskTotalBytes) {
		return errInvalidTelemetry
	}
	return nil
}

func validWorkerModule(module pb.Module) bool {
	return module == pb.Module_PROXY || module == pb.Module_CDN || module == pb.Module_ROUTING
}

func validReasonCode(value string) bool {
	if len(value) > 64 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}

func validHealthVersion(version *pb.Version, module pb.Module) bool {
	return version != nil && version.Target != nil && version.Target.Module == module &&
		validTarget(version.Target) && version.Revision > 0 && len(version.ContentSha256) == 32 &&
		len(version.ProtoReflect().GetUnknown()) == 0
}

func validateHealth(h *pb.Health, now time.Time, seen map[pb.Module]bool) error {
	if h == nil || len(h.ReasonCode) > 64 || !utf8.ValidString(h.ReasonCode) ||
		strings.IndexFunc(h.ReasonCode, unicode.IsControl) >= 0 || h.LastProbeUnixMs < 0 ||
		h.BirdFibCount > 1000000000 || h.KernelFibCount > 1000000000 || h.MultipathRouteCount > 1000000000 ||
		len(h.ProtoReflect().GetUnknown()) != 0 {
		return errInvalidTelemetry
	}
	if stats := h.CdnCache; stats != nil {
		if h.Module != pb.Module_CDN || !h.Reachable || len(stats.ProtoReflect().GetUnknown()) > 0 ||
			stats.MemoryLimit > 4<<30 || stats.DiskLimit > 16<<30 ||
			stats.MemoryBytes > stats.MemoryLimit || stats.DiskBytes > stats.DiskLimit ||
			stats.DiskPendingBytes > stats.DiskLimit-stats.DiskBytes {
			return errInvalidTelemetry
		}
	}
	if len(h.RoutingPeers) > 0 {
		if h.Module != pb.Module_ROUTING || h.Active == nil || !h.Reachable || len(h.RoutingPeers) > 64 {
			return errInvalidTelemetry
		}
		ids := map[string]bool{}
		var embeddedFIB uint64
		for index, peer := range h.RoutingPeers {
			if peer == nil || len(peer.PeerId) != 16 || ids[string(peer.PeerId)] || len(peer.ProtoReflect().GetUnknown()) > 0 ||
				peer.AcceptedCount > 10000000 || peer.ExportedCount > 10000000 || peer.KernelExportedCount > 1000000000 {
				return errInvalidTelemetry
			}
			switch peer.State {
			case "unknown", "idle", "connect", "active", "opensent", "openconfirm", "established", "close":
			default:
				return errInvalidTelemetry
			}
			if index == 0 {
				embeddedFIB = peer.KernelExportedCount
			} else if peer.KernelExportedCount != embeddedFIB {
				return errInvalidTelemetry
			}
			ids[string(peer.PeerId)] = true
		}
		if h.BirdFibCount != 0 && h.BirdFibCount != embeddedFIB ||
			h.Ready && h.KernelFibCount != embeddedFIB {
			return errInvalidTelemetry
		}
	}
	if h.Module == pb.Module_ROUTING && h.BirdFibCount != 0 && h.KernelFibCount != h.BirdFibCount && h.Ready {
		return errInvalidTelemetry
	}
	if h.Module != pb.Module_ROUTING && (h.BirdFibCount != 0 || h.KernelFibCount != 0 || h.MultipathRouteCount != 0) {
		return errInvalidTelemetry
	}
	if h.Module == pb.Module_MODULE_UNSPECIFIED {
		if h.Reachable || h.BuildId != "" || len(h.Features) != 0 {
			return errInvalidTelemetry
		}
		if h.Active != nil && (h.Active.Target == nil || !validTarget(h.Active.Target) || h.Active.Revision == 0 ||
			len(h.Active.ContentSha256) != 32) {
			return errInvalidTelemetry
		}
		return nil
	}
	if !validWorkerModule(h.Module) || seen[h.Module] || h.LastProbeUnixMs <= 0 || len(h.Features) > maxHealthFeatures ||
		!validReasonCode(h.ReasonCode) {
		return errInvalidTelemetry
	}
	seen[h.Module] = true
	probed := time.UnixMilli(h.LastProbeUnixMs)
	if probed.Before(now.Add(-telemetryClockSkew)) || probed.After(now.Add(telemetryClockSkew)) {
		return errInvalidTelemetry
	}
	if h.BuildId != "" && !validTelemetryText(h.BuildId, 128, true) {
		return errInvalidTelemetry
	}
	if h.Reachable && h.BuildId == "" && h.ReasonCode != "invalid_capability" {
		return errInvalidTelemetry
	}
	if !h.Reachable && (h.Ready || h.Active != nil) {
		return errInvalidTelemetry
	}
	if h.Ready && (h.Active == nil || h.ReasonCode != "") {
		return errInvalidTelemetry
	}
	if h.Active != nil && !validHealthVersion(h.Active, h.Module) {
		return errInvalidTelemetry
	}
	features := make(map[string]bool, len(h.Features))
	for _, feature := range h.Features {
		if !validTelemetryText(feature, 64, true) || features[feature] {
			return errInvalidTelemetry
		}
		features[feature] = true
	}
	return nil
}

func insertWorkerHealth(ctx context.Context, tx *sql.Tx, machine []byte, health []*pb.Health) error {
	for _, h := range health {
		if h == nil || h.Module == pb.Module_MODULE_UNSPECIFIED {
			continue
		}
		if h.Module == pb.Module_ROUTING && len(h.RoutingPeers) > 0 {
			// Ignore observations racing activation or a rollback. A foreign
			// peer ID must never be able to write another machine's history.
			for _, peer := range h.RoutingPeers {
				_, err := tx.ExecContext(ctx, `INSERT INTO route_observations
 (id,peer_id,sampled_at,state,accepted_count,exported_count,fib_count)
 SELECT ?,p.id,?,?,?,?,? FROM bgp_peers p JOIN router_plans r ON r.id=p.plan_id
 JOIN assignments a ON a.id=r.assignment_id AND a.active_rev=r.revision
 WHERE p.id=? AND a.machine_id=? AND a.module=2 AND a.retired_at IS NULL AND a.resource_id=?
 AND a.id=? AND a.active_rev=? AND a.active_digest=?
 ON DUPLICATE KEY UPDATE id=route_observations.id`, releaseID(), time.UnixMilli(h.LastProbeUnixMs).UTC(), peer.State,
					peer.AcceptedCount, peer.ExportedCount, peer.KernelExportedCount, peer.PeerId, machine, h.Active.Target.ResourceId, h.Active.Target.AssignmentId, h.Active.Revision, h.Active.ContentSha256)
				if err != nil {
					return err
				}
			}
			_, err := tx.ExecContext(ctx, `DELETE o FROM route_observations o JOIN bgp_peers p ON p.id=o.peer_id
 JOIN router_plans r ON r.id=p.plan_id JOIN assignments a ON a.id=r.assignment_id
 WHERE a.machine_id=? AND o.sampled_at<UTC_TIMESTAMP(6)-INTERVAL 1 DAY`, machine)
			if err != nil {
				return err
			}
		}
		if h.Module == pb.Module_ROUTING && h.Active != nil && h.Active.Target != nil && h.Reachable {
			if _, err := tx.ExecContext(ctx, `INSERT INTO routing_fib_observations
 (id,machine_id,assignment_id,revision,sampled_at,bird_count,kernel_count,multipath_count)
 SELECT ?,a.machine_id,a.id,a.active_rev,?,?,?,? FROM assignments a
 WHERE a.id=? AND a.machine_id=? AND a.module=2 AND a.retired_at IS NULL AND a.active_rev=? AND a.active_digest=?
 ON DUPLICATE KEY UPDATE id=routing_fib_observations.id`,
				releaseID(), time.UnixMilli(h.LastProbeUnixMs).UTC(), birdFIB(h),
				h.KernelFibCount, h.MultipathRouteCount, h.Active.Target.AssignmentId, machine,
				h.Active.Revision, h.Active.ContentSha256); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM routing_fib_observations
 WHERE machine_id=? AND sampled_at<UTC_TIMESTAMP(6)-INTERVAL 1 DAY`, machine); err != nil {
				return err
			}
		}
		features := h.Features
		if features == nil {
			features = []string{}
		}
		rawFeatures, err := json.Marshal(features)
		if err != nil {
			return err
		}
		var cacheJSON any
		if h.CdnCache != nil {
			raw, err := json.Marshal(h.CdnCache)
			if err != nil {
				return err
			}
			cacheJSON = raw
		}
		var resource, assignment, digest any
		var revision any
		if h.Active != nil && h.Active.Target != nil {
			resource, assignment, revision, digest = h.Active.Target.ResourceId, h.Active.Target.AssignmentId,
				h.Active.Revision, h.Active.ContentSha256
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO machine_worker_health
 (machine_id,module,reachable,ready,build_id,features,active_resource_id,active_assignment_id,
  active_revision,active_digest,reason_code,last_probe_unix_ms,cdn_cache,updated_at)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
			machine, uint16(h.Module), h.Reachable, h.Ready, h.BuildId, rawFeatures, resource, assignment,
			revision, digest, h.ReasonCode, h.LastProbeUnixMs, cacheJSON); err != nil {
			return err
		}
	}
	return nil
}

func birdFIB(h *pb.Health) uint64 {
	if h.GetBirdFibCount() != 0 {
		return h.GetBirdFibCount()
	}
	return maxKernelExport(h.GetRoutingPeers())
}

func maxKernelExport(peers []*pb.RoutingPeerSample) uint64 {
	for _, peer := range peers {
		return peer.GetKernelExportedCount()
	}
	return 0
}

func validTarget(t *pb.Target) bool {
	if len(t.ResourceId) != 16 || len(t.AssignmentId) != 16 || len(t.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	switch t.Module {
	case pb.Module_CDN, pb.Module_PROXY, pb.Module_ROUTING:
		return true
	default:
		return false
	}
}

func validTelemetryText(value string, limit int, required bool) bool {
	if !utf8.ValidString(value) || len([]rune(value)) > limit || strings.TrimSpace(value) != value ||
		strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	return !required || value != ""
}
