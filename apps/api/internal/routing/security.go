package routing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	sec "edge.local/platform/contracts/security"
)

// Security administration shares the platform-wide grant check and audit
// transaction with network operations. It never creates a routing release.
type SecurityChange struct {
	Operation string   `json:"operation"`
	Reason    string   `json:"reason"`
	Source    string   `json:"source,omitempty"`
	Services  []string `json:"services,omitempty"`
	Machines  []string `json:"machines,omitempty"`
	TTL       int64    `json:"ttl,omitempty"`
	ID        string   `json:"id,omitempty"`
	Priority  uint32   `json:"priority,omitempty"`
}
type SecurityResult struct {
	ID       string `json:"id"`
	Revision uint64 `json:"revision,string"`
}
type SecurityOverview struct {
	Revision  uint64            `json:"revision,string"`
	PublicKey string            `json:"public_key"`
	Now       int64             `json:"now"`
	Machines  []json.RawMessage `json:"machines"`
	Rules     []json.RawMessage `json:"rules"`
	Events    []json.RawMessage `json:"events"`
	WAF       []json.RawMessage `json:"waf"`
	Trend     []json.RawMessage `json:"trend"`
	Hits      []json.RawMessage `json:"hits"`
}

func securityAdmin(ctx context.Context, tx *sql.Tx, actor string, lock bool) error {
	admin, err := networkGrant(ctx, tx, actor, lock)
	if err != nil {
		return err
	}
	if !admin {
		return ErrDenied
	}
	return nil
}

func (s *Service) Security(ctx context.Context, actor string) (SecurityOverview, error) {
	var out SecurityOverview
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err = securityAdmin(ctx, tx, actor, false); err != nil {
		return out, err
	}
	out.PublicKey = hex.EncodeToString(sec.SigningKey(s.secret).Public().(ed25519.PublicKey))
	if err = tx.QueryRowContext(ctx, `SELECT revision,UNIX_TIMESTAMP() FROM security_revision WHERE singleton=1`).Scan(&out.Revision, &out.Now); err != nil {
		return out, err
	}
	for _, q := range []struct {
		dst   *[]json.RawMessage
		query string
	}{
		{&out.Machines, `SELECT JSON_OBJECT('id',LOWER(HEX(m.id)),'name',m.name,'state',m.lifecycle,'seen',p.seen_unix,'report',JSON_EXTRACT(p.report,'$'))
 FROM machines m LEFT JOIN security_receipts p ON m.id=p.machine_id ORDER BY m.name,m.id LIMIT 1000`},
		{&out.Rules, `SELECT JSON_OBJECT('rule',JSON_EXTRACT(r.definition,'$'),'reason',r.reason,'actor',LOWER(HEX(r.actor_id)),'revoked',r.revoked_revision IS NOT NULL,
 'machines',JSON_EXTRACT((SELECT JSON_ARRAYAGG(LOWER(HEX(t.machine_id)) ORDER BY t.machine_id) FROM security_targets t WHERE t.rule_id=r.id),'$'))
 FROM security_rules r ORDER BY (r.revoked_revision IS NULL AND r.expires_unix>UNIX_TIMESTAMP()) DESC,r.revision DESC LIMIT 512`},
		{&out.Events, `SELECT JSON_OBJECT('machine',LOWER(HEX(machine_id)),'time',sampled_unix,'kind',kind,'network',source_network,'count',occurrences,'action',action,'until',until_unix)
 FROM security_events ORDER BY sampled_unix DESC,event_id LIMIT 100`},
		{&out.WAF, `SELECT JSON_OBJECT('id',LOWER(HEX(e.request_id)),'site',LOWER(HEX(e.site_id)),'machine',LOWER(HEX(b.machine_id)),'policy',LOWER(HEX(e.policy_id)),'time',TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',e.sampled_at),
 'priority',e.priority,'action',e.decision,'review',v.reason,'crs_phase',e.crs_phase,'crs_rule_ids',JSON_EXTRACT(e.crs_rule_ids,'$')) FROM cdn_waf_events e
 JOIN cdn_access_logs l ON l.request_id=e.request_id JOIN cdn_access_batches b ON b.batch_id=l.batch_id
 LEFT JOIN security_reviews v ON v.request_id=e.request_id AND v.priority=e.priority
 WHERE e.sampled_at>UTC_TIMESTAMP()-INTERVAL 1 DAY ORDER BY e.sampled_at DESC,e.request_id,e.priority LIMIT 100`},
		{&out.Hits, `SELECT JSON_OBJECT('policy',LOWER(HEX(e.policy_id)),'priority',e.priority,'action',e.decision,'hits',COUNT(*),'reviews',COUNT(v.request_id))
 FROM cdn_waf_events e LEFT JOIN security_reviews v ON v.request_id=e.request_id AND v.priority=e.priority
 WHERE e.sampled_at>UTC_TIMESTAMP()-INTERVAL 1 DAY GROUP BY e.policy_id,e.priority,e.decision ORDER BY COUNT(*) DESC LIMIT 100`},
		{&out.Trend, `SELECT JSON_OBJECT('hour',h,'kind',k,'total',n) FROM (
 SELECT sampled_unix DIV 3600 h,kind k,SUM(occurrences) n FROM security_events WHERE sampled_unix>UNIX_TIMESTAMP()-86400 GROUP BY h,k
 UNION ALL SELECT TIMESTAMPDIFF(SECOND,'1970-01-01 00:00:00',sampled_at) DIV 3600 h,'waf' k,COUNT(DISTINCT request_id) n FROM cdn_waf_events
 WHERE sampled_at>UTC_TIMESTAMP()-INTERVAL 1 DAY GROUP BY h) trend ORDER BY h`},
	} {
		*q.dst = []json.RawMessage{}
		rows, err := tx.QueryContext(ctx, q.query)
		if err != nil {
			return out, err
		}
		for rows.Next() {
			var v []byte
			if err = rows.Scan(&v); err != nil {
				rows.Close()
				return out, err
			}
			*q.dst = append(*q.dst, v)
		}
		if err = rows.Err(); err != nil {
			return out, err
		}
		rows.Close()
	}
	return out, nil
}

func (s *Service) ChangeSecurity(ctx context.Context, actor, key string, version uint64, c SecurityChange) (SecurityResult, error) {
	var result SecurityResult
	if version == 0 || !validKey(key) || len(strings.TrimSpace(c.Reason)) < 3 || utf8.RuneCountInString(c.Reason) > 256 || strings.IndexFunc(c.Reason, unicode.IsControl) >= 0 {
		return result, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err = securityAdmin(ctx, tx, actor, true); err != nil {
		return result, err
	}
	var now int64
	if err = tx.QueryRowContext(ctx, `SELECT revision,UNIX_TIMESTAMP() FROM security_revision WHERE singleton=1 FOR UPDATE`).Scan(&result.Revision, &now); err != nil {
		return result, err
	}
	raw, _ := json.Marshal([]any{version, c})
	digest := sha256.Sum256(raw)
	var prior, stored []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(REPEAT('00',16)) AND action_key='security.change' AND client_key=?`, actor, key).Scan(&prior, &stored)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || json.Unmarshal(stored, &result) != nil {
			return result, ErrConflict
		}
		return result, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if result.Revision != version {
		return result, ErrPolicyRevision
	}
	result.Revision++
	result.ID = c.ID
	switch c.Operation {
	case "exempt", "deny":
		result.ID = hex.EncodeToString(mustRandomID())
		rule := sec.Rule{ID: result.ID, Action: c.Operation, Services: c.Services, Source: c.Source, Expires: now + c.TTL}
		if !rule.Valid() || c.TTL < 60 || c.TTL > sec.MaxTTL || len(c.Machines) == 0 || len(c.Machines) > 64 || c.ID != "" || c.Priority != 0 {
			return result, ErrInvalid
		}
		encoded, _ := json.Marshal(rule)
		_, err = tx.ExecContext(ctx, `INSERT INTO security_rules(id,revision,definition,actor_id,reason,expires_unix) VALUES(UNHEX(?),?,?,UNHEX(?),?,?)`, result.ID, result.Revision, encoded, actor, c.Reason, rule.Expires)
		if err != nil {
			return result, err
		}
		for i, m := range c.Machines {
			if !sec.ValidID(m) || slices.Contains(c.Machines[:i], m) {
				return result, ErrInvalid
			}
			var n int
			if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_targets t JOIN security_rules r ON r.id=t.rule_id WHERE t.machine_id=UNHEX(?) AND r.revoked_revision IS NULL AND r.expires_unix>?`, m, now).Scan(&n); err != nil {
				return result, err
			}
			if n >= sec.MaxRules {
				return result, ErrConflict
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO security_targets(machine_id,rule_id) SELECT id,UNHEX(?) FROM machines WHERE id=UNHEX(?) AND lifecycle NOT IN ('revoked','retired')`, result.ID, m)
			if err != nil {
				return result, err
			}
			if requireOne(res) != nil {
				return result, ErrNotFound
			}
		}
	case "revoke", "review", "unreview":
		if !sec.ValidID(c.ID) || len(c.Machines) != 0 || len(c.Services) != 0 || c.Source != "" || c.TTL != 0 {
			return result, ErrInvalid
		}
		var res sql.Result
		if c.Operation == "revoke" {
			if c.Priority != 0 {
				return result, ErrInvalid
			}
			res, err = tx.ExecContext(ctx, `UPDATE security_rules SET revoked_revision=? WHERE id=UNHEX(?) AND revoked_revision IS NULL AND expires_unix>?`, result.Revision, c.ID, now)
		} else if c.Operation == "review" {
			res, err = tx.ExecContext(ctx, `INSERT INTO security_reviews SELECT request_id,priority,UNHEX(?),?,UTC_TIMESTAMP(6) FROM cdn_waf_events WHERE request_id=UNHEX(?) AND priority=?`, actor, c.Reason, c.ID, c.Priority)
		} else {
			res, err = tx.ExecContext(ctx, `DELETE FROM security_reviews WHERE request_id=UNHEX(?) AND priority=?`, c.ID, c.Priority)
		}
		if isDuplicate(err) {
			return result, ErrConflict
		}
		if err != nil {
			return result, err
		}
		if requireOne(res) != nil {
			return result, ErrNotFound
		}
	default:
		return result, ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, `UPDATE security_revision SET revision=? WHERE singleton=1`, result.Revision); err != nil {
		return result, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(?,UNHEX(REPEAT('00',16)),?,?,UNHEX(?),?,?,UTC_TIMESTAMP(6))`, mustRandomID(), actor, "security."+c.Operation, result.ID, requestID(ctx), digest[:]); err != nil {
		return result, err
	}
	stored, _ = json.Marshal(result)
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at) VALUES(?,UNHEX(?),UNHEX(REPEAT('00',16)),'security.change',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, mustRandomID(), actor, key, digest[:], stored); err != nil {
		return result, err
	}
	return result, tx.Commit()
}
