package routing

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
)

// Include unresolved dispatches even after their execution deadline. Without
// a newer verified receipt the old device might still own the address.
type ingressPlan struct {
	machine, org string
	ready        bool
	summary      PlanSummary
}

func ingressPlans(ctx context.Context, tx *sql.Tx) ([]ingressPlan, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),LOWER(HEX(m.org_id)),ps.summary,
 COALESCE(m.lifecycle='online' AND r.verified=1 AND a.active_rev=r.revision
 AND w.ready=1 AND w.reachable=1 AND w.active_assignment_id=a.id AND w.active_revision=a.active_rev
 AND w.active_digest=a.active_digest AND JSON_CONTAINS(w.features,JSON_QUOTE('host_network_v1'))
 AND w.updated_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND
 AND w.last_probe_unix_ms BETWEEN UNIX_TIMESTAMP(UTC_TIMESTAMP(6)-INTERVAL 90 SECOND)*1000
 AND UNIX_TIMESTAMP(UTC_TIMESTAMP(6)+INTERVAL 10 SECOND)*1000
 AND EXISTS(SELECT 1 FROM machine_sessions s JOIN machine_credentials k
 ON k.machine_id=m.id AND k.auth_epoch=m.auth_epoch AND s.cert_digest=k.cert_digest
 WHERE s.machine_id=m.id AND s.epoch=m.session_epoch AND s.lease_until>UTC_TIMESTAMP(6)
 AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)),0)
 FROM assignments a JOIN machines m ON m.id=a.machine_id
 JOIN routing_releases r ON r.assignment_id=a.id
 JOIN routing_plan_specs ps ON ps.change_id=r.change_id
 LEFT JOIN machine_worker_health w ON w.machine_id=a.machine_id AND w.module=2
 WHERE a.module=2 AND (r.revision=a.active_rev OR
 (r.revision>a.active_rev AND (r.verified IS NULL AND (r.first_epoch IS NOT NULL OR r.expires_at>UTC_TIMESTAMP(6))
 OR r.error_code='router_rollback_failed')))`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []ingressPlan
	for rows.Next() {
		var p ingressPlan
		var summary []byte
		if err = rows.Scan(&p.machine, &p.org, &summary, &p.ready); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(summary, &p.summary); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (p ingressPlan) announces(ip netip.Addr) bool {
	for _, peer := range p.summary.Peers {
		for _, prefix := range peer.ExportPrefixes {
			cidr, err := netip.ParsePrefix(prefix)
			if err == nil && cidr.Contains(ip) {
				return true
			}
		}
	}
	return false
}
func (p ingressPlan) address(ip string) (HostAddress, bool) {
	for _, h := range p.summary.HostAddresses {
		if h.Address == ip {
			return h, true
		}
	}
	return HostAddress{}, false
}

func sameDelivery(a, b HostAddress) bool {
	return a.AuthorizationID == b.AuthorizationID && a.Prefix == b.Prefix && a.AnycastGroup == b.AnycastGroup
}

func checkDelivery(candidate ingressPlan, others []ingressPlan) error {
	for _, a := range candidate.summary.HostAddresses {
		backend := a.Mode != "forward"
		for _, peer := range others {
			if peer.machine == candidate.machine {
				continue
			}
			b, ok := peer.address(a.Address)
			if !ok {
				if peer.announces(netip.MustParseAddr(a.Address)) {
					return ErrConflict
				}
				continue
			}
			if !sameDelivery(a, b) || candidate.org != peer.org {
				return ErrConflict
			}
			if a.Mode != "forward" && b.Mode != "forward" && a.AnycastGroup == "" {
				return ErrConflict
			}
			if a.Backend == peer.machine && b.Mode != "forward" && peer.ready {
				backend = true
			}
			if b.Backend == candidate.machine && a.Mode == "forward" {
				return ErrConflict
			}
		}
		if !backend {
			return ErrConflict
		}
	}
	for _, peer := range others {
		if peer.machine == candidate.machine {
			continue
		}
		for _, a := range peer.summary.HostAddresses {
			if a.Backend == candidate.machine || candidate.announces(netip.MustParseAddr(a.Address)) {
				b, ok := candidate.address(a.Address)
				if !ok || !sameDelivery(a, b) {
					return ErrConflict
				}
			}
		}
	}
	return nil
}

func guardHostRelease(ctx context.Context, tx *sql.Tx, machine []byte, changeID string, plan *artifact.RouterPlan) error {
	// Serializing publication (not data traffic or draft creation) prevents
	// concurrent first allocations from both observing an unused address.
	if _, err := tx.ExecContext(ctx, `INSERT INTO routing_network_locks(id) VALUES(UNHEX(REPEAT('00',16)))
 ON DUPLICATE KEY UPDATE id=VALUES(id)`); err != nil {
		return err
	}
	var summary []byte
	var restricted bool
	p := ingressPlan{machine: hex.EncodeToString(machine)}
	if err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(m.org_id)),ps.summary,
 (JSON_CONTAINS(m.capabilities,JSON_QUOTE('host_network_v1')) AND NOT JSON_CONTAINS(m.capabilities,JSON_QUOTE('routing_bird_v1')))
 FROM machines m JOIN routing_plan_specs ps ON m.id=ps.machine_id
 WHERE m.id=? AND ps.change_id=UNHEX(?) AND m.lifecycle IN ('online','enrolled','unknown')`, machine, changeID).
		Scan(&p.org, &summary, &restricted); err != nil {
		return err
	}
	if err := json.Unmarshal(summary, &p.summary); err != nil {
		return err
	}
	if restricted && (plan.Intent.Engine != control.RoutingIntent_HOST_NETWORK_V1 || plan.Intent.BgpEnabled) {
		return ErrConflict
	}
	if plan.Intent.Engine == control.RoutingIntent_HOST_NETWORK_V1 {
		key, err := hostWorkerKey(ctx, tx, machine)
		if err != nil {
			return err
		}
		for _, t := range plan.ServiceTunnels {
			if !slices.Equal(t.LocalPublicKey, key) {
				return ErrConflict
			}
		}
	}
	peers, err := ingressPlans(ctx, tx)
	if err != nil {
		return err
	}
	for _, peer := range peers {
		if peer.machine == p.machine && peer.summary.HostNetwork && !p.summary.HostNetwork {
			return ErrConflict
		}
	}
	return checkDelivery(p, peers)
}

// VIPIngressTx returns the actual serving machines, after checking *every*
// possible origin. Health for HOST_NETWORK_V1 includes a live TCP check and
// exact BIRD export evidence. Absence of an origin is not evidence of health.
func VIPIngressTx(ctx context.Context, tx *sql.Tx, vip netip.Addr) ([]string, error) {
	lookup, err := NewVIPLookup(ctx, tx)
	if err != nil {
		return nil, err
	}
	return lookup(vip)
}

func NewVIPLookup(ctx context.Context, tx *sql.Tx) (func(netip.Addr) ([]string, error), error) {
	plans, err := ingressPlans(ctx, tx)
	if err != nil {
		return nil, err
	}
	return func(vip netip.Addr) ([]string, error) {
		return lookupVIP(ctx, tx, plans, vip)
	}, nil
}

func lookupVIP(ctx context.Context, tx *sql.Tx, plans []ingressPlan, vip netip.Addr) ([]string, error) {
	if !vip.IsValid() || vip.Is4In6() || vip.Zone() != "" {
		return nil, ErrInvalid
	}
	// Legacy-only origins had no host inventory. Preserve their existing
	// listener policy until one origin explicitly opts into managed delivery.
	if !slices.ContainsFunc(plans, func(p ingressPlan) bool {
		_, has := p.address(vip.String())
		return has || p.summary.HostNetwork && p.announces(vip)
	}) {
		return []string{}, nil
	}
	serving := map[string]bool{}
	expected := map[string]bool{}
	var group *HostAddress
	var org string
	for _, p := range plans {
		bind, has := p.address(vip.String())
		announced := p.announces(vip)
		if !has && !announced {
			continue
		}
		if !p.ready || !has || !p.summary.HostNetwork || announced && bind.ProbePort == 0 {
			return nil, ErrConflict
		}
		if group == nil {
			group = &bind
			org = p.org
		} else if org != p.org || !sameDelivery(*group, bind) {
			return nil, ErrConflict
		}
		if bind.Mode != "forward" {
			serving[p.machine] = true
		}
		if !announced {
			continue
		}
		if bind.Mode == "forward" {
			expected[bind.Backend] = true
		} else {
			expected[p.machine] = true
		}
	}
	if group == nil {
		return []string{}, nil
	}
	if len(expected) == 0 || len(serving) > 1 && group.AnycastGroup == "" {
		return nil, ErrConflict
	}
	var authorized bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM prefix_authorizations
 WHERE id=UNHEX(?) AND expires_at>UTC_TIMESTAMP(6))`, group.AuthorizationID).Scan(&authorized); err != nil {
		return nil, err
	}
	if !authorized {
		return nil, ErrConflict
	}
	ids := make([]string, 0, len(expected))
	for id := range expected {
		if !serving[id] {
			return nil, ErrConflict
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}
