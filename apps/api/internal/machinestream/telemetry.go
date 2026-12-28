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
	telemetryCapability = "telemetry_v1"
)

// saveCapabilities stores only the bounded, known strings advertised by the
// authenticated agent. It is diagnostic metadata, not authorization to deploy
// a module; every release remains independently authorized.
func (s *Service) saveCapabilities(ctx context.Context, machine []byte, reported []string) error {
	known := make([]string, 0, 4)
	for _, capability := range []string{policy.CDNCapability, "proxy_forward_v1", "link_probe", telemetryCapability} {
		if slices.Contains(reported, capability) {
			known = append(known, capability)
		}
	}
	raw, err := json.Marshal(known)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "UPDATE machines SET capabilities=? WHERE id=?", raw, machine)
	return err
}

// ReportTelemetry binds a sample to the authenticated machine and its current
// credential. Inventory is retained once per machine; time series are bounded
// and deduplicated by sequence or identical sample time.
func (s *Service) ReportTelemetry(ctx context.Context, machine, cert []byte, msg *pb.Telemetry) (uint64, error) {
	if len(machine) != 16 || len(cert) != 32 || msg == nil {
		return 0, errInvalidTelemetry
	}
	if err := validateTelemetry(msg); err != nil {
		return 0, errInvalidTelemetry
	}
	if msg.Inventory == nil && msg.Resources == nil {
		// Existing health-only clients remain readable without creating an
		// inventory row from missing data.
		return msg.Sequence, nil
	}
	if msg.Inventory == nil || msg.Resources == nil {
		return 0, errInvalidTelemetry
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	defer tx.Rollback()
	var ok int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines m JOIN machine_credentials k
 ON k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
 WHERE m.id=? AND k.cert_digest=? AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 AND m.lifecycle IN ('enrolled','online','unknown') FOR UPDATE`, machine, cert).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, status.Error(codes.Unauthenticated, "machine credentials rejected")
	}
	if err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	var oldBoot []byte
	var oldSequence uint64
	var oldSampledText string
	err = tx.QueryRowContext(ctx, `SELECT boot_id,sequence, DATE_FORMAT(sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM machine_inventory WHERE machine_id=? FOR UPDATE`, machine).Scan(&oldBoot, &oldSequence, &oldSampledText)
	if err == nil && len(oldBoot) == len(msg.BootId) && string(oldBoot) == string(msg.BootId) && msg.Sequence <= oldSequence {
		if err := tx.Commit(); err != nil {
			return 0, status.Error(codes.Unavailable, "telemetry unavailable")
		}
		return oldSequence, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	inv, res := msg.Inventory, msg.Resources
	sampled := time.UnixMilli(msg.SampledAtUnixMs).UTC()
	var oldSampled time.Time
	if oldSampledText != "" {
		oldSampled, err = time.Parse(time.RFC3339Nano, oldSampledText)
		if err != nil {
			return 0, status.Error(codes.Unavailable, "telemetry unavailable")
		}
	}
	if len(oldBoot) == len(msg.BootId) && string(oldBoot) == string(msg.BootId) && !sampled.After(oldSampled) {
		return 0, errInvalidTelemetry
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
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO capacity_samples
 (id,machine_id,sampled_at,cpu_millis,ram_bytes,disk_bytes,open_fds)
 VALUES(?,?,?,?,?,?,?)
 ON DUPLICATE KEY UPDATE cpu_millis=VALUES(cpu_millis),ram_bytes=VALUES(ram_bytes),
 disk_bytes=VALUES(disk_bytes),open_fds=VALUES(open_fds)`, id, machine, sampled,
		res.CpuMillis, res.MemoryUsedBytes, res.DiskUsedBytes, res.OpenFds)
	if err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM capacity_samples
 WHERE machine_id=? AND sampled_at < (
   SELECT cutoff FROM (
     SELECT sampled_at AS cutoff FROM capacity_samples
     WHERE machine_id=? ORDER BY sampled_at DESC LIMIT 1 OFFSET ?
   ) old_samples
 )`, machine, machine, telemetryMaxSample-1)
	if err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	if err = tx.Commit(); err != nil {
		return 0, status.Error(codes.Unavailable, "telemetry unavailable")
	}
	return msg.Sequence, nil
}

var errInvalidTelemetry = status.Error(codes.InvalidArgument, "invalid telemetry")

func validateTelemetry(msg *pb.Telemetry) error {
	if len(msg.BootId) != 16 || msg.Sequence == 0 || msg.SampledAtUnixMs <= 0 ||
		len(msg.Health) > 16 || len(msg.ProtoReflect().GetUnknown()) != 0 {
		return errInvalidTelemetry
	}
	now := time.Now()
	sampled := time.UnixMilli(msg.SampledAtUnixMs)
	if sampled.Before(now.Add(-telemetryClockSkew)) || sampled.After(now.Add(telemetryClockSkew)) {
		return errInvalidTelemetry
	}
	for _, h := range msg.Health {
		if h == nil || len(h.ReasonCode) > 64 || !utf8.ValidString(h.ReasonCode) ||
			strings.IndexFunc(h.ReasonCode, unicode.IsControl) >= 0 || h.LastProbeUnixMs < 0 {
			return errInvalidTelemetry
		}
		if h.Active != nil && (h.Active.Target == nil || !validTarget(h.Active.Target) || h.Active.Revision == 0 ||
			len(h.Active.ContentSha256) != 32) {
			return errInvalidTelemetry
		}
	}
	if msg.Inventory == nil && msg.Resources == nil {
		return nil
	}
	if msg.Inventory == nil || msg.Resources == nil {
		return errInvalidTelemetry
	}
	inv, res := msg.Inventory, msg.Resources
	if !validTelemetryText(inv.Hostname, 253, true) || !validTelemetryText(inv.Os, 64, true) ||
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
