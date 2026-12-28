package routing

import (
	"context"
	"database/sql"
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
	PeerID        string `json:"peer_id"`
	PeerIP        string `json:"peer_ip"`
	State         string `json:"state"`
	AcceptedCount uint64 `json:"accepted_count"`
	ExportedCount uint64 `json:"exported_count"`
	FIBCount      uint64 `json:"fib_count"`
	SampledAt     string `json:"sampled_at"`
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
	ObservedAt      string            `json:"observed_at,omitempty"`
	Peers           []PeerObservation `json:"peers"`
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
	out := RouteView{Authorizations: authorizations}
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
		item.Prefixes = append([]string(nil), summary.OriginPrefixes...)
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
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),m.lifecycle,
 COALESCE((SELECT state FROM routing_releases rr WHERE rr.machine_id=m.id ORDER BY revision DESC LIMIT 1),''),
 COALESCE((SELECT CAST(revision AS CHAR) FROM routing_releases rr WHERE rr.machine_id=m.id ORDER BY revision DESC LIMIT 1),''),
 COALESCE((SELECT verified FROM routing_releases rr WHERE rr.machine_id=m.id ORDER BY revision DESC LIMIT 1),0),
 COALESCE(w.reachable,0),COALESCE(w.ready,0),COALESCE(w.reason_code,''),COALESCE(DATE_FORMAT(w.updated_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM machines m JOIN assignments a ON a.machine_id=m.id AND a.module=2 AND a.retired_at IS NULL
 LEFT JOIN machine_worker_health w ON w.machine_id=m.id AND w.module=2 ORDER BY m.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MachineHealth
	for rows.Next() {
		var item MachineHealth
		var observedAt string
		if err := rows.Scan(&item.MachineID, &item.Lifecycle, &item.ReleaseState, &item.ReleaseRevision,
			&item.Verified, &item.WorkerReachable, &item.WorkerReady, &item.ReasonCode, &observedAt); err != nil {
			return nil, err
		}
		item.Peers = []PeerObservation{}
		item.ObservedAt = observedAt
		observations, err := latestObservations(ctx, tx, item.MachineID)
		if err != nil {
			return nil, err
		}
		item.Peers = observations
		for _, observation := range item.Peers {
			if observation.FIBCount > item.FIBCount {
				item.FIBCount = observation.FIBCount
			}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func latestObservations(ctx context.Context, tx *sql.Tx, machineID string) ([]PeerObservation, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),p.peer_ip,o.state,o.accepted_count,o.exported_count,
 o.fib_count,DATE_FORMAT(o.sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM bgp_peers p JOIN router_plans r ON r.id=p.plan_id JOIN routing_plan_specs ps ON ps.plan_id=r.id
 JOIN route_observations o ON o.peer_id=p.id
 WHERE ps.machine_id=UNHEX(?) AND o.sampled_at=(SELECT MAX(x.sampled_at) FROM route_observations x WHERE x.peer_id=p.id)
 ORDER BY p.peer_ip`, machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PeerObservation{}
	for rows.Next() {
		var item PeerObservation
		var peerRaw []byte
		if err := rows.Scan(&item.PeerID, &peerRaw, &item.State, &item.AcceptedCount, &item.ExportedCount,
			&item.FIBCount, &item.SampledAt); err != nil {
			return nil, err
		}
		peer, ok := netip.AddrFromSlice(peerRaw)
		if !ok {
			return nil, ErrInvalid
		}
		item.PeerIP = peer.String()
		out = append(out, item)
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
	return Preview{Digest: change.Digest, Warnings: []string{}, Changes: []string{
		"BIRD engine: " + fmt.Sprintf("%t", plan.Intent.Enabled),
		fmt.Sprintf("BGP neighbors: %d", len(plan.Peers)),
		fmt.Sprintf("Origin prefixes: %d", len(plan.OriginPrefixes)),
		fmt.Sprintf("Kernel WireGuard links: %d", len(plan.Links)),
	}}, nil
}
