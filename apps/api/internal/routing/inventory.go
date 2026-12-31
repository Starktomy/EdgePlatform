package routing

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
)

type PeerView struct {
	ID          string `json:"id"`
	MachineID   string `json:"machine_id"`
	PlanID      string `json:"plan_id"`
	ChangeID    string `json:"change_id"`
	PlanState   string `json:"plan_state"`
	PeerASN     uint32 `json:"peer_asn"`
	Family      uint32 `json:"family"`
	LocalIP     string `json:"local_ip"`
	PeerIP      string `json:"peer_ip"`
	Multihop    uint32 `json:"multihop"`
	MaxPrefixes uint32 `json:"max_prefixes"`
	PasswordSet bool   `json:"password_set"`
	Enabled     bool   `json:"enabled"`
	BFD         bool   `json:"bfd"`
}

type Announcement struct {
	MachineID string   `json:"machine_id"`
	PlanID    string   `json:"plan_id"`
	ChangeID  string   `json:"change_id"`
	State     string   `json:"state"`
	OriginASN uint32   `json:"origin_asn"`
	Prefixes  []string `json:"prefixes"`
}

type RouteView struct {
	Authorizations []PrefixAuthorization `json:"authorizations"`
	Announcements  []Announcement        `json:"announcements"`
}

type PeerObservation struct {
	PeerID              string `json:"peer_id"`
	PeerIP              string `json:"peer_ip"`
	State               string `json:"state"`
	AcceptedCount       uint64 `json:"accepted_count"`
	ExportedCount       uint64 `json:"exported_count"`
	FIBCount            uint64 `json:"fib_count"`
	KernelFIBCount      uint64 `json:"kernel_fib_count"`
	MultipathRouteCount uint64 `json:"multipath_route_count"`
	SampledAt           string `json:"sampled_at"`
}

type MachineHealth struct {
	MachineID       string            `json:"machine_id"`
	Lifecycle       string            `json:"lifecycle"`
	ReleaseState    string            `json:"release_state"`
	ReleaseRevision string            `json:"release_revision,omitempty"`
	Verified        bool              `json:"verified"`
	WorkerReachable bool              `json:"worker_reachable"`
	WorkerReady     bool              `json:"worker_ready"`
	ReasonCode      string            `json:"reason_code"`
	FIBCount        uint64            `json:"fib_count"`
	KernelFIBCount  uint64            `json:"kernel_fib_count"`
	MultipathRoutes uint64            `json:"multipath_route_count"`
	FIBMismatch     bool              `json:"fib_mismatch"`
	ObservedAt      string            `json:"observed_at,omitempty"`
	Peers           []PeerObservation `json:"peers"`
}

type RouterMachine struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Lifecycle   string `json:"lifecycle"`
	FaultDomain string `json:"fault_domain"`
	Routing     bool   `json:"routing_enabled"`
	HostOnly    bool   `json:"host_only"`
}

func (s *Service) ListRouterMachines(ctx context.Context, actor string) ([]RouterMachine, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),m.name,m.lifecycle,m.fault_domain,
 EXISTS(SELECT 1 FROM assignments a WHERE a.machine_id=m.id AND a.module=2 AND a.retired_at IS NULL),
 COALESCE(JSON_CONTAINS(m.capabilities,JSON_QUOTE('host_network_v1')) AND
 NOT JSON_CONTAINS(m.capabilities,JSON_QUOTE('routing_bird_v1')),0)
 FROM machines m ORDER BY m.name,m.id LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]RouterMachine, 0)
	for rows.Next() {
		var item RouterMachine
		if err = rows.Scan(&item.ID, &item.Name, &item.Lifecycle, &item.FaultDomain, &item.Routing, &item.HostOnly); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) ListPeers(ctx context.Context, actor string) ([]PeerView, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(ps.machine_id)),LOWER(HEX(r.id)),
 LOWER(HEX(ps.change_id)),c.state,p.peer_asn,p.family,p.local_ip,p.peer_ip,p.multihop,p.max_prefixes,
 p.auth_ref IS NOT NULL,p.enabled,EXISTS(SELECT 1 FROM bfd_profiles b WHERE b.peer_id=p.id)
 FROM bgp_peers p JOIN router_plans r ON r.id=p.plan_id JOIN routing_plan_specs ps ON ps.plan_id=r.id
 JOIN change_sets c ON c.id=ps.change_id ORDER BY ps.created_at DESC,p.peer_ip LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PeerView
	for rows.Next() {
		var item PeerView
		var localRaw, remoteRaw []byte
		if err := rows.Scan(&item.ID, &item.MachineID, &item.PlanID, &item.ChangeID, &item.PlanState,
			&item.PeerASN, &item.Family, &localRaw, &remoteRaw, &item.Multihop, &item.MaxPrefixes,
			&item.PasswordSet, &item.Enabled, &item.BFD); err != nil {
			return nil, err
		}
		local, ok1 := netip.AddrFromSlice(localRaw)
		remote, ok2 := netip.AddrFromSlice(remoteRaw)
		if !ok1 || !ok2 {
			return nil, ErrInvalid
		}
		item.LocalIP, item.PeerIP = local.String(), remote.String()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) Routes(ctx context.Context, actor string) (RouteView, error) {
	if !validID(actor) {
		return RouteView{}, ErrInvalid
	}
	authorizations, err := s.ListPrefixAuthorizations(ctx, actor)
	if err != nil {
		return RouteView{}, err
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return RouteView{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return RouteView{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(ps.machine_id)),LOWER(HEX(r.id)),LOWER(HEX(c.id)),
 c.state,r.local_asn,ps.summary FROM routing_plan_specs ps JOIN router_plans r ON r.id=ps.plan_id
 JOIN change_sets c ON c.id=ps.change_id WHERE c.state<>'rejected' ORDER BY ps.created_at DESC LIMIT 500`)
	if err != nil {
		return RouteView{}, err
	}
	defer rows.Close()
	out := RouteView{Authorizations: authorizations, Announcements: []Announcement{}}
	for rows.Next() {
		var item Announcement
		var summaryRaw []byte
		if err := rows.Scan(&item.MachineID, &item.PlanID, &item.ChangeID, &item.State, &item.OriginASN, &summaryRaw); err != nil {
			return RouteView{}, err
		}
		var summary PlanSummary
		if json.Unmarshal(summaryRaw, &summary) != nil {
			return RouteView{}, ErrInvalid
		}
		item.Prefixes = append([]string{}, summary.OriginPrefixes...)
		out.Announcements = append(out.Announcements, item)
	}
	return out, rows.Err()
}

func (s *Service) ListPlans(ctx context.Context, actor string) ([]Plan, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(ps.change_id)),LOWER(HEX(r.id)),LOWER(HEX(ps.machine_id)),
 LOWER(HEX(r.assignment_id)),r.revision,c.state,r.enabled,r.bgp_enabled,r.local_asn,r.router_ip,r.fib_mode,ps.summary
 FROM routing_plan_specs ps JOIN router_plans r ON r.id=ps.plan_id JOIN change_sets c ON c.id=ps.change_id
 ORDER BY ps.created_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Plan
	for rows.Next() {
		var item Plan
		var routerRaw, summaryRaw []byte
		if err := rows.Scan(&item.ChangeID, &item.ID, &item.MachineID, &item.AssignmentID, &item.Revision,
			&item.State, &item.Enabled, &item.BGPEnabled, &item.LocalASN, &routerRaw, &item.FIBMode, &summaryRaw); err != nil {
			return nil, err
		}
		router, ok := netip.AddrFromSlice(routerRaw)
		if !ok {
			return nil, ErrInvalid
		}
		item.RouterID = router.String()
		if json.Unmarshal(summaryRaw, &item.Config) != nil {
			return nil, ErrInvalid
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) Health(ctx context.Context, actor string) ([]MachineHealth, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	// Keep the last verified release and diagnostic timestamps even when
	// a crashed API cannot mark its sessions offline. A peer observation
	// belongs to this worker probe only when their sample times match.
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),
 CASE WHEN m.lifecycle='online' AND ms.machine_id IS NULL THEN 'unknown' ELSE m.lifecycle END,
 CASE WHEN rr.operation_id IS NULL THEN '' WHEN rr.verified=1 THEN 'verified'
 WHEN rr.verified=0 THEN 'failed' WHEN rr.expires_at<=UTC_TIMESTAMP(6) THEN 'expired' ELSE 'pending' END,
 COALESCE(CAST(rr.revision AS CHAR),''),COALESCE(rr.verified,0),
 COALESCE(w.reachable AND ms.machine_id IS NOT NULL AND w.updated_at>UTC_TIMESTAMP(6)-INTERVAL 2 MINUTE
 AND w.last_probe_unix_ms>UNIX_TIMESTAMP(NOW(3)-INTERVAL 2 MINUTE)*1000
 AND w.last_probe_unix_ms<=UNIX_TIMESTAMP(NOW(3)+INTERVAL 2 MINUTE)*1000,0),
 COALESCE(w.ready AND w.active_resource_id=m.id AND w.active_assignment_id=a.id
 AND w.active_revision=a.active_rev AND w.active_digest=a.active_digest,0),
 COALESCE(w.reason_code,''),COALESCE(DATE_FORMAT(w.updated_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(LOWER(HEX(p.id)),''),p.peer_ip,COALESCE(o.state,'unknown'),COALESCE(o.accepted_count,0),
 COALESCE(o.exported_count,0),COALESCE(o.fib_count,0),COALESCE(fo.bird_count,0),COALESCE(fo.kernel_count,0),
 COALESCE(fo.multipath_count,0),COALESCE(DATE_FORMAT(COALESCE(o.sampled_at,
 (SELECT MAX(x.sampled_at) FROM route_observations x WHERE x.peer_id=p.id)),'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM machines m JOIN assignments a ON a.machine_id=m.id AND a.module=2 AND a.retired_at IS NULL
 LEFT JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND m.lifecycle='online'
 AND ms.lease_until>UTC_TIMESTAMP(6)
 AND EXISTS(SELECT 1 FROM machine_credentials mc WHERE mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest
 AND mc.auth_epoch=m.auth_epoch AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6))
 LEFT JOIN routing_releases rr ON rr.machine_id=m.id AND rr.assignment_id=a.id AND rr.revision=a.desired_rev
 LEFT JOIN machine_worker_health w ON w.machine_id=m.id AND w.module=2
 LEFT JOIN router_plans r ON r.assignment_id=a.id AND r.revision=a.active_rev
 LEFT JOIN bgp_peers p ON p.plan_id=r.id AND p.enabled=1
 LEFT JOIN route_observations o ON o.peer_id=p.id
 AND o.sampled_at=TIMESTAMPADD(MICROSECOND,w.last_probe_unix_ms*1000,'1970-01-01 00:00:00')
 LEFT JOIN routing_fib_observations fo ON fo.machine_id=m.id AND fo.assignment_id=a.id
 AND fo.revision=a.active_rev
 AND fo.sampled_at=TIMESTAMPADD(MICROSECOND,w.last_probe_unix_ms*1000,'1970-01-01 00:00:00')
 ORDER BY m.id,p.peer_ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MachineHealth{}
	for rows.Next() {
		var item MachineHealth
		var obs PeerObservation
		var peerRaw []byte
		var birdFIB, kernelFIB, multipath uint64
		if err := rows.Scan(&item.MachineID, &item.Lifecycle, &item.ReleaseState, &item.ReleaseRevision, &item.Verified,
			&item.WorkerReachable, &item.WorkerReady, &item.ReasonCode, &item.ObservedAt,
			&obs.PeerID, &peerRaw, &obs.State, &obs.AcceptedCount, &obs.ExportedCount, &obs.FIBCount,
			&birdFIB, &kernelFIB, &multipath, &obs.SampledAt); err != nil {
			return nil, err
		}
		item.FIBCount = birdFIB
		item.KernelFIBCount, item.MultipathRoutes = kernelFIB, multipath
		item.FIBMismatch = birdFIB != kernelFIB
		item.WorkerReady = item.WorkerReachable && item.WorkerReady
		if !item.WorkerReady && item.ReasonCode != "kernel_fib_mismatch" {
			item.FIBCount, item.KernelFIBCount, item.MultipathRoutes = 0, 0, 0
			item.FIBMismatch = false
		}
		if len(out) == 0 || out[len(out)-1].MachineID != item.MachineID {
			item.Peers = []PeerObservation{}
			out = append(out, item)
		}
		if obs.PeerID != "" {
			addr, ok := netip.AddrFromSlice(peerRaw)
			if !ok {
				return nil, ErrInvalid
			}
			obs.PeerIP = addr.String()
			if !item.WorkerReady {
				obs.State = "unknown"
				obs.AcceptedCount, obs.ExportedCount, obs.FIBCount = 0, 0, 0
			}
			obs.KernelFIBCount, obs.MultipathRouteCount = kernelFIB, multipath
			h := &out[len(out)-1]
			h.Peers = append(h.Peers, obs)
		}
	}
	return out, rows.Err()
}

type Preview struct {
	Digest   string   `json:"digest"`
	Warnings []string `json:"warnings"`
	Changes  []string `json:"changes"`
}

// PreviewChange compiles a planned change without advancing a true assignment
// or staging an encrypted artifact. base_revision prevents a reviewer from
// applying a preview to a plan that was replaced concurrently.
func (s *Service) PreviewChange(ctx context.Context, actor, changeID, baseRevision string) (Preview, error) {
	if !validID(actor) || !validID(changeID) || baseRevision == "" || len(baseRevision) > 20 {
		return Preview{}, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Preview{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return Preview{}, err
	}
	change, err := loadChangeTx(ctx, tx, changeID)
	if err != nil {
		return Preview{}, err
	}
	if change.BaseRevision != baseRevision || change.State == "rejected" || change.State == "expired" {
		return Preview{}, ErrConflict
	}
	var planID []byte
	if err = tx.QueryRowContext(ctx, "SELECT plan_id FROM routing_plan_specs WHERE change_id=UNHEX(?)", changeID).Scan(&planID); err != nil {
		return Preview{}, err
	}
	plan, err := s.buildPlanTx(ctx, tx, planID)
	if err != nil {
		return Preview{}, err
	}
	preview := Preview{Digest: change.Digest, Warnings: []string{}, Changes: []string{
		"BIRD engine: " + fmt.Sprintf("%t", plan.Intent.Enabled && (!change.Config.HostNetwork || change.Config.BGPEnabled)),
		fmt.Sprintf("BGP neighbors: %d", len(plan.Peers)),
		fmt.Sprintf("Origin prefixes: %d", len(plan.OriginPrefixes)),
		fmt.Sprintf("Kernel WireGuard links: %d", len(plan.Links)),
		fmt.Sprintf("ECMP: %t (%d paths)", plan.Ecmp, plan.EcmpMaxPaths),
		fmt.Sprintf("RPKI servers: %d", len(plan.RpkiServers)),
	}}
	if change.Config.HostNetwork {
		preview.Changes = append(preview.Changes, fmt.Sprintf("业务 IP %d 个，业务隧道 %d 条", len(plan.HostAddresses), len(plan.ServiceTunnels)))
		for _, a := range plan.HostAddresses {
			preview.Changes = append(preview.Changes, fmt.Sprintf("%s %s %s %s，探测端口 %d，入口组 %s", a.Address, a.Mode, a.Device, a.NextHop, a.ProbePort, a.AnycastGroup))
		}
		preview.Warnings = append(preview.Warnings, "这是整机网络快照，未保留的受管地址与隧道会在切换时移除")
	}
	return preview, nil
}
