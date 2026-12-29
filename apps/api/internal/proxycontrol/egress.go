// Package proxycontrol selects proxy-owned control-plane options that fit the
// existing signed artifact fields.
package proxycontrol

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sort"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

var ErrInvalid = errors.New("invalid proxy control input")

type egressCandidate struct {
	id           [16]byte
	dedicated    [16]byte
	hasDedicated bool
	exclusive    bool
}

// ApplyEgressTx embeds both source addresses for an explicitly selected
// machine pool. Unselected managed addresses must never affect a snapshot.
// Existing installations can continue using locally mapped legacy references.
func ApplyEgressTx(ctx context.Context, tx *sql.Tx, machine []byte, plan *artifact.ProxyPlan) error {
	if len(machine) != 16 || plan.GetAccess() == nil {
		return ErrInvalid
	}
	var pool []byte
	err := tx.QueryRowContext(ctx, "SELECT pool_id FROM proxy_egress_selections WHERE machine_id=?", machine).Scan(&pool)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(pool) == 0 {
		principals := make([][]byte, 0, len(plan.Access.Upsert))
		for _, b := range plan.Access.Upsert {
			principals = append(principals, b.GetPrincipalId())
		}
		plan.Egress = nil
		plan.EgressPolicyRef, err = selectLegacyEgress(ctx, tx, machine, principals)
		return err
	}
	if len(pool) != 16 || [16]byte(pool) == ([16]byte{}) {
		return ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.ip,a.state,
 EXISTS(SELECT 1 FROM dedicated_egress d WHERE d.address_id=a.id AND d.released_at IS NULL)
 FROM egress_addresses a JOIN egress_pools p ON p.id=a.pool_id
 WHERE a.machine_id=? AND a.pool_id=? AND p.managed=TRUE AND p.exclusive_ip=FALSE`, machine, pool)
	if err != nil {
		return err
	}
	defer rows.Close()
	pair := new(artifact.ProxyEgress)
	for rows.Next() {
		var raw []byte
		var state string
		var reserved bool
		if err = rows.Scan(&raw, &state, &reserved); err != nil {
			return err
		}
		ip, ok := netip.AddrFromSlice(raw)
		if !ok || ip.Is4In6() || (!ip.IsGlobalUnicast() && !ip.IsLoopback()) || state != "available" || reserved {
			return ErrInvalid
		}
		if ip.Is4() && len(pair.Ipv4) == 0 {
			pair.Ipv4 = raw
		} else if ip.Is6() && len(pair.Ipv6) == 0 {
			pair.Ipv6 = raw
		} else {
			return ErrInvalid
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(pair.Ipv4)+len(pair.Ipv6) == 0 {
		return ErrInvalid
	}
	plan.EgressPolicyRef = pool
	plan.Egress = pair
	return nil
}

// selectLegacyEgress returns one egress address id only when it is unambiguous
// for every principal in the plan. ProxyPlan has one plan-wide egress
// reference, so per-principal dedicated addresses are intentionally not
// flattened into an unsafe global selection.
func selectLegacyEgress(ctx context.Context, tx *sql.Tx, machine []byte, principals [][]byte) ([]byte, error) {
	if len(machine) != 16 {
		return nil, ErrInvalid
	}
	unique := make(map[[16]byte]bool, len(principals))
	for _, principal := range principals {
		if len(principal) != 16 {
			return nil, ErrInvalid
		}
		var key [16]byte
		copy(key[:], principal)
		unique[key] = true
	}
	if len(unique) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.id,a.ip,p.exclusive_ip,d.principal_id
 FROM egress_addresses a
 JOIN egress_pools p ON p.id=a.pool_id
 LEFT JOIN dedicated_egress d ON d.address_id=a.id AND d.released_at IS NULL
 WHERE a.machine_id=? AND p.managed=FALSE AND a.state IN ('available','reserved')
 ORDER BY a.id`, machine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := make([]egressCandidate, 0)
	for rows.Next() {
		var rawID, rawIP, dedicated []byte
		var exclusive bool
		if err := rows.Scan(&rawID, &rawIP, &exclusive, &dedicated); err != nil {
			return nil, err
		}
		add, ok := netip.AddrFromSlice(rawIP)
		if len(rawID) != 16 || !ok || add.IsUnspecified() || add.IsMulticast() ||
			len(dedicated) != 0 && len(dedicated) != 16 {
			continue
		}
		var item egressCandidate
		copy(item.id[:], rawID)
		item.exclusive = exclusive
		if len(dedicated) == 16 {
			copy(item.dedicated[:], dedicated)
			item.hasDedicated = true
		}
		candidates = append(candidates, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pickEgress(candidates, unique), nil
}

func pickEgress(candidates []egressCandidate, principals map[[16]byte]bool) []byte {
	if len(principals) == 0 {
		return nil
	}
	sort.Slice(candidates, func(i, j int) bool { return bytes.Compare(candidates[i].id[:], candidates[j].id[:]) < 0 })
	var dedicated, shared *egressCandidate
	for index := range candidates {
		candidate := &candidates[index]
		if candidate.hasDedicated {
			if len(principals) == 1 && principals[candidate.dedicated] && dedicated == nil {
				dedicated = candidate
			}
			continue
		}
		if candidate.exclusive {
			continue
		}
		if shared == nil {
			shared = candidate
		}
	}
	if len(principals) == 1 && dedicated != nil {
		return append([]byte(nil), dedicated.id[:]...)
	}
	if shared != nil {
		return append([]byte(nil), shared.id[:]...)
	}
	return nil
}
