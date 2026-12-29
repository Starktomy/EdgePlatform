package proxycontrol

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"

	access "edge.local/platform/contracts/gen/access/v1"
	"edge.local/platform/contracts/policy"
)

// LoadPoliciesTx reads the exact administrative policy rows referenced by a
// proxy snapshot. The resulting protobuf travels inside the signed artifact,
// so the worker does not depend on an unmanaged local mirror for enforcement.
func LoadPoliciesTx(ctx context.Context, tx *sql.Tx, ids [][]byte) (map[[16]byte]*access.AccessPolicy, error) {
	unique := make(map[[16]byte]bool)
	order := make([][]byte, 0, len(ids))
	for _, raw := range ids {
		if len(raw) == 0 {
			continue
		}
		if len(raw) != 16 {
			return nil, ErrInvalid
		}
		var key [16]byte
		copy(key[:], raw)
		if key == ([16]byte{}) {
			return nil, ErrInvalid
		}
		if !unique[key] {
			unique[key] = true
			order = append(order, bytes.Clone(raw))
		}
	}
	out := make(map[[16]byte]*access.AccessPolicy, len(order))
	if len(order) == 0 {
		return out, nil
	}
	marks := strings.TrimSuffix(strings.Repeat("?,", len(order)), ",")
	args := make([]any, len(order))
	for index := range order {
		args[index] = order[index]
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,max_sessions,max_devices,rate_bps,CAST(sources AS CHAR)
 FROM proxy_policies WHERE id IN (`+marks+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var rawID []byte
		var maxConnections, maxDevices uint32
		var rateBPS uint64
		var sourcesRaw string
		if err := rows.Scan(&rawID, &maxConnections, &maxDevices, &rateBPS, &sourcesRaw); err != nil {
			return nil, err
		}
		if len(rawID) != 16 {
			return nil, ErrInvalid
		}
		var sources []string
		if json.Unmarshal([]byte(sourcesRaw), &sources) != nil || sources == nil || len(sources) > policy.MaxProxyPolicySources {
			return nil, ErrInvalid
		}
		normalized := make([]string, 0, len(sources))
		seen := make(map[string]bool, len(sources))
		for _, raw := range sources {
			prefix, parseErr := netip.ParsePrefix(raw)
			if parseErr != nil || !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return nil, ErrInvalid
			}
			value := prefix.String()
			if !seen[value] {
				seen[value] = true
				normalized = append(normalized, value)
			}
		}
		var key [16]byte
		copy(key[:], rawID)
		out[key] = &access.AccessPolicy{MaxConnections: maxConnections, MaxDevices: maxDevices,
			RateBps: rateBPS, Sources: normalized}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(unique) {
		return nil, ErrInvalid
	}
	return out, nil
}
