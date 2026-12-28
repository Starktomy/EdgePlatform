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
)

var ErrInvalid = errors.New("invalid proxy control input")

type egressCandidate struct {
	id           [16]byte
	dedicated    [16]byte
	hasDedicated bool
	exclusive    bool
}

// SelectEgressRefTx returns one egress address id only when it is unambiguous
// for every principal in the plan. ProxyPlan has one plan-wide egress
// reference, so per-principal dedicated addresses are intentionally not
// flattened into an unsafe global selection.
func SelectEgressRefTx(ctx context.Context, tx *sql.Tx, machine []byte, principals [][]byte) ([]byte, error) {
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
 WHERE a.machine_id=? AND a.state IN ('available','reserved')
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
