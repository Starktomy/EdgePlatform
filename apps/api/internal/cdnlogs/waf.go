package cdnlogs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
)

var errBadWAF = errors.New("WAF evidence does not match the dispatched site policy")

type evidenceRule struct {
	Kind       string          `json:"kind"`
	Expression string          `json:"expression"`
	Priority   uint32          `json:"priority"`
	Action     string          `json:"action"`
	Limit      json.RawMessage `json:"rate_limit"`
}

func (r evidenceRule) accepts(mode, decision string) bool {
	if mode == "observe" || r.Action == "log" {
		return decision == "observe" || decision == "uninspected"
	}
	if mode != "enforce" {
		return false
	}
	switch decision {
	case "block":
		return r.Action == "block" && r.Limit == nil
	case "rate_limit":
		return r.Action == "block" && r.Limit != nil
	case "challenge", "cleared":
		return r.Action == "challenge"
	case "reject_body":
		return true
	default:
		return false
	}
}

// Resolve immutable bindings even after a newer release replaces the manifest.
// An agent cannot supply an unrelated policy ID or turn an origin 403 into a hit.
func storeWAF(ctx context.Context, tx *sql.Tx, site []byte, revision uint64, lines []*control.CDNAccessLine) error {
	count := 0
	for _, line := range lines {
		count += len(line.WafHits)
	}
	if count == 0 {
		return nil
	}
	var id, raw []byte
	var mode string
	err := tx.QueryRowContext(ctx, `SELECT p.id,b.mode_key,p.rules FROM site_versions v
 JOIN waf_bindings b ON b.version_id=v.id JOIN waf_policies p ON p.id=b.policy_id
 WHERE v.site_id=? AND v.revision=? ORDER BY b.priority LIMIT 1`, site, revision).Scan(&id, &mode, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return errBadWAF
	}
	if err != nil {
		return err
	}
	var rules []evidenceRule
	if json.Unmarshal(raw, &rules) != nil {
		return errBadWAF
	}
	byPriority := make(map[uint32]evidenceRule, len(rules))
	for _, rule := range rules {
		byPriority[rule.Priority] = rule
	}
	const tuple = "(?,?,?,?,?,?,?,?)"
	args := make([]any, 0, 8*min(512, count))
	flush := func() error {
		_, err := tx.ExecContext(ctx, `INSERT INTO cdn_waf_events(request_id,priority,site_id,policy_id,sampled_at,decision,crs_phase,crs_rule_ids) VALUES `+
			strings.Repeat(tuple+",", len(args)/8-1)+tuple, args...)
		args = args[:0]
		return err
	}
	for _, line := range lines {
		for _, hit := range line.WafHits {
			rule, ok := byPriority[hit.Priority]
			if !ok || !rule.accepts(mode, hit.Decision) {
				return errBadWAF
			}
			var ids any
			if hit.CrsPhase != 0 {
				if rule.Kind != "managed" || !strings.HasPrefix(rule.Expression, "crs-v4-pl") {
					return errBadWAF
				}
				ids, _ = json.Marshal(hit.CrsRuleIds)
			}
			args = append(args, line.RequestId, hit.Priority, site, id, time.UnixMilli(line.SampledAtUnixMs).UTC(), hit.Decision, hit.CrsPhase, ids)
			if len(args) == 8*512 {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	if len(args) > 0 {
		return flush()
	}
	return nil
}
