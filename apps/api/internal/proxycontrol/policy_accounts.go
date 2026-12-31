package proxycontrol

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"edge.local/platform/contracts/policy"
)

var ErrPolicyRevision = errors.New("proxy policy revision changed")

func validPolicyID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// AccountPolicy is the customer-controlled portion of one account's proxy
// admission policy. Revision zero represents the default, unrestricted policy.
type AccountPolicy struct {
	ID             string   `json:"id,omitempty"`
	Revision       string   `json:"revision"`
	MaxConnections uint32   `json:"max_connections"`
	MaxDevices     uint32   `json:"max_devices"`
	RateBps        string   `json:"rate_bps"`
	Sources        []string `json:"sources"`
}

// PolicyUpdate is normalized before it is compared, hashed, audited or saved.
type PolicyUpdate struct {
	MaxConnections uint32
	MaxDevices     uint32
	RateBps        string
	Sources        []string
}

func NormalizePolicy(in PolicyUpdate) (PolicyUpdate, error) {
	rate, err := strconv.ParseUint(in.RateBps, 10, 64)
	if err != nil {
		return PolicyUpdate{}, ErrInvalid
	}
	if len(in.Sources) > policy.MaxProxyPolicySources {
		return PolicyUpdate{}, ErrInvalid
	}
	unique := make(map[string]bool, len(in.Sources))
	sources := make([]string, 0, len(in.Sources))
	for _, raw := range in.Sources {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return PolicyUpdate{}, ErrInvalid
		}
		prefix, parseErr := netip.ParsePrefix(raw)
		if parseErr != nil || !prefix.IsValid() || prefix.Addr().Is4In6() {
			return PolicyUpdate{}, ErrInvalid
		}
		normalized := prefix.Masked().String()
		if !unique[normalized] {
			unique[normalized] = true
			sources = append(sources, normalized)
		}
	}
	if len(sources) > policy.MaxProxyPolicySources {
		return PolicyUpdate{}, ErrInvalid
	}
	slices.Sort(sources)
	return PolicyUpdate{MaxConnections: in.MaxConnections, MaxDevices: in.MaxDevices,
		RateBps: strconv.FormatUint(rate, 10), Sources: sources}, nil
}

func samePolicy(a AccountPolicy, b PolicyUpdate) bool {
	return a.MaxConnections == b.MaxConnections && a.MaxDevices == b.MaxDevices &&
		a.RateBps == b.RateBps && slices.Equal(a.Sources, b.Sources)
}

func decodePolicy(id string, revision uint64, maxConnections, maxDevices uint32, rate uint64, raw string) (AccountPolicy, error) {
	var sources []string
	if json.Unmarshal([]byte(raw), &sources) != nil || sources == nil || len(sources) > policy.MaxProxyPolicySources {
		return AccountPolicy{}, ErrInvalid
	}
	normalized, err := NormalizePolicy(PolicyUpdate{MaxConnections: maxConnections, MaxDevices: maxDevices,
		RateBps: strconv.FormatUint(rate, 10), Sources: sources})
	if err != nil {
		return AccountPolicy{}, err
	}
	return AccountPolicy{ID: id, Revision: strconv.FormatUint(revision, 10), MaxConnections: normalized.MaxConnections,
		MaxDevices: normalized.MaxDevices, RateBps: normalized.RateBps, Sources: normalized.Sources}, nil
}

func LatestPolicyTx(ctx context.Context, tx *sql.Tx, principal string) (AccountPolicy, error) {
	policies, err := LatestPoliciesTx(ctx, tx, []string{principal})
	return policies[principal], err
}

// LatestPoliciesTx loads the policy for each account in one page, including
// defaults for accounts which have never had an explicit policy.
func LatestPoliciesTx(ctx context.Context, tx *sql.Tx, principals []string) (map[string]AccountPolicy, error) {
	policies := make(map[string]AccountPolicy, len(principals))
	if len(principals) == 0 {
		return policies, nil
	}
	args := make([]any, len(principals))
	for i, principal := range principals {
		if !validPolicyID(principal) {
			return nil, ErrInvalid
		}
		args[i] = principal
		policies[principal] = AccountPolicy{Revision: "0", RateBps: "0", Sources: []string{}}
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.principal_id)),LOWER(HEX(p.id)),p.revision,p.max_sessions,p.max_devices,p.rate_bps,
 COALESCE(CAST(p.sources AS CHAR),'[]') FROM proxy_policies p
 WHERE p.principal_id IN (`+strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(principals)), ",")+`)
 AND p.revision=(SELECT MAX(v.revision) FROM proxy_policies v WHERE v.principal_id=p.principal_id)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var principal, id, raw string
		var revision, rate uint64
		var connections, devices uint32
		if err := rows.Scan(&principal, &id, &revision, &connections, &devices, &rate, &raw); err != nil {
			return nil, err
		}
		decoded, err := decodePolicy(id, revision, connections, devices, rate, raw)
		if err != nil {
			return nil, err
		}
		policies[principal] = decoded
	}
	return policies, rows.Err()
}

func PolicyByIDTx(ctx context.Context, tx *sql.Tx, principal, id string) (AccountPolicy, error) {
	if !validPolicyID(principal) || !validPolicyID(id) {
		return AccountPolicy{}, ErrInvalid
	}
	var revision uint64
	var maxConnections, maxDevices uint32
	var rate uint64
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT revision,max_sessions,max_devices,rate_bps,
 COALESCE(CAST(sources AS CHAR),'[]') FROM proxy_policies
 WHERE id=UNHEX(?) AND principal_id=UNHEX(?)`, id, principal).
		Scan(&revision, &maxConnections, &maxDevices, &rate, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountPolicy{}, ErrInvalid
	}
	if err != nil {
		return AccountPolicy{}, err
	}
	return decodePolicy(id, revision, maxConnections, maxDevices, rate, raw)
}

// SavePolicyTx inserts an immutable policy row. Callers must hold the
// principal lock and have checked their optimistic precondition or replay.
func SavePolicyTx(ctx context.Context, tx *sql.Tx, principal string, in PolicyUpdate) (AccountPolicy, bool, error) {
	current, err := LatestPolicyTx(ctx, tx, principal)
	if err != nil {
		return AccountPolicy{}, false, err
	}
	if samePolicy(current, in) {
		return current, false, nil
	}
	revision, err := strconv.ParseUint(current.Revision, 10, 64)
	if err != nil || revision == ^uint64(0) {
		return AccountPolicy{}, false, ErrRevisionExhausted
	}
	revision++
	var idBytes [16]byte
	if _, err = rand.Read(idBytes[:]); err != nil {
		return AccountPolicy{}, false, err
	}
	id := hex.EncodeToString(idBytes[:])
	sources, err := json.Marshal(in.Sources)
	if err != nil {
		return AccountPolicy{}, false, ErrInvalid
	}
	rate, err := strconv.ParseUint(in.RateBps, 10, 64)
	if err != nil {
		return AccountPolicy{}, false, ErrInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_policies
 (id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,?,?)`, id, principal, revision, `[]`, sources, `[]`,
		in.MaxConnections, in.MaxDevices, rate)
	if err != nil {
		return AccountPolicy{}, false, err
	}
	return AccountPolicy{ID: id, Revision: strconv.FormatUint(revision, 10),
		MaxConnections: in.MaxConnections, MaxDevices: in.MaxDevices,
		RateBps: strconv.FormatUint(rate, 10), Sources: append(make([]string, 0, len(in.Sources)), in.Sources...)}, true, nil
}
