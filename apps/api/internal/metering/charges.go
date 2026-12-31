package metering

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
)

// Bound the prepared statement parameter count and packet size independently
// of the number of workers, identities, or metrics represented in one batch.
const chargeChunk = 256

func insertMany(ctx context.Context, tx *sql.Tx, head, tail string, width int, args []any) error {
	row := "(" + placeholders(width) + "),"
	for chunk := range slices.Chunk(args, chargeChunk*width) {
		query := head + strings.TrimSuffix(strings.Repeat(row, len(chunk)/width), ",") + tail
		if _, err := tx.ExecContext(ctx, query, chunk...); err != nil {
			return err
		}
	}
	return nil
}

func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// Read or lock primary keys in the same order on all replicas. Binary IDs
// are represented as strings only as map keys and always bound as bytes.
func queryIDs(ctx context.Context, tx *sql.Tx, ids []string, head, tail string, read func(*sql.Rows) error) error {
	for chunk := range slices.Chunk(ids, chargeChunk) {
		args := make([]any, len(chunk))
		for i, key := range chunk {
			args[i] = []byte(key)
		}
		rows, err := tx.QueryContext(ctx, head+"("+placeholders(len(chunk))+")"+tail, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			if err := read(rows); err != nil {
				rows.Close()
				return err
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	return nil
}

// Validate each distinct ownership tuple. Joining the supplied tuple, not
// independent IN lists, prevents mixing identities from different customers.
type usageOwner struct {
	Entitlement string `json:"e"`
	Resource    string `json:"r"`
	Principal   string `json:"p"`
	Credential  string `json:"c"`
	Generation  uint64 `json:"v"`
	Endpoint    string `json:"x"`
}

func checkOwners(ctx context.Context, tx *sql.Tx, batch *control.UsageBatch, lines []*control.UsageLine, proxy bool) error {
	owners := make(map[usageOwner]struct{}, len(lines))
	for _, l := range lines {
		if proxy && !bytes.Equal(l.ResourceId, batch.AssignmentId) {
			return ErrInvalid
		}
		owners[usageOwner{hex.EncodeToString(l.EntitlementId), hex.EncodeToString(l.ResourceId), hex.EncodeToString(l.PrincipalId),
			hex.EncodeToString(l.CredentialId), l.CredentialGeneration, hex.EncodeToString(l.EndpointId)}] = struct{}{}
	}
	raw, err := json.Marshal(slices.Collect(maps.Keys(owners)))
	if err != nil {
		return err
	}
	var matched int
	if proxy {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM JSON_TABLE(?, '$[*]' COLUMNS(
 e CHAR(32) PATH '$.e',p CHAR(32) PATH '$.p',c CHAR(32) PATH '$.c',
 v BIGINT UNSIGNED PATH '$.v',x CHAR(32) PATH '$.x')) AS j
 JOIN proxy_principals p ON p.id=UNHEX(j.p) AND p.entitlement_id=UNHEX(j.e)
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=UNHEX(j.c) AND v.generation=j.v
 LEFT JOIN endpoint_access a ON a.principal_id=p.id AND a.endpoint_id=UNHEX(j.x)
 WHERE j.x='' OR a.endpoint_id IS NOT NULL`, raw).Scan(&matched)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM JSON_TABLE(?, '$[*]' COLUMNS(
 e CHAR(32) PATH '$.e',r CHAR(32) PATH '$.r')) AS j
 JOIN cdn_releases r ON r.assignment_id=? AND r.revision=? AND r.first_epoch IS NOT NULL
 JOIN cdn_release_sites s ON s.operation_id=r.operation_id AND s.site_id=UNHEX(j.r) AND s.entitlement_id=UNHEX(j.e)
 JOIN entitlements e ON e.id=s.entitlement_id AND e.project_id=s.project_id`, raw, batch.AssignmentId, batch.PolicyRevision).Scan(&matched)
	}
	if err != nil {
		return err
	}
	if matched != len(owners) {
		return ErrInvalid
	}
	return nil
}

type chargePlan struct {
	project []byte
	policy  string
}

type chargePeriod struct {
	project, pool, id              []byte
	metric                         string
	start                          time.Time
	ceiling, consumed, held, delta uint64
}

type chargeGrant struct {
	entitlement, period []byte
	expires             time.Time
	available, delta    uint64
}

type rate struct {
	start, end time.Time
	num, den   uint64
}

type chargeItem struct {
	period *chargePeriod
	grant  *chargeGrant
	billed uint64
	at     time.Time
}

func storeCharges(ctx context.Context, tx *sql.Tx, batch *control.UsageBatch, lines []*control.UsageLine) error {
	proxy := lines[0].Metric == "proxy_transfer"
	if err := checkOwners(ctx, tx, batch, lines, proxy); err != nil {
		return err
	}
	plans := map[string]chargePlan{}
	grants := map[string]*chargeGrant{}
	for _, line := range lines {
		plans[string(line.EntitlementId)] = chargePlan{}
		if proxy {
			grants[string(line.QuotaGrantId)] = nil
		}
	}
	err := queryIDs(ctx, tx, slices.Sorted(maps.Keys(plans)), `SELECT e.id,e.project_id,CAST(pi.policy AS CHAR)
 FROM entitlements e FORCE INDEX(PRIMARY) STRAIGHT_JOIN plan_items pi ON pi.plan_version=e.plan_version AND pi.line_no=e.line_no
 WHERE e.id IN `, " ORDER BY e.id FOR UPDATE", func(rows *sql.Rows) error {
		var id []byte
		var plan chargePlan
		if err := rows.Scan(&id, &plan.project, &plan.policy); err != nil {
			return err
		}
		plans[string(id)] = plan
		return nil
	})
	if err != nil {
		return err
	}

	// A grant may cover the final flush on a UTC month boundary. Determine
	// its period before locking, then verify the grant again under lock.
	grantIDs := slices.Sorted(maps.Keys(grants))
	err = queryIDs(ctx, tx, grantIDs, `SELECT id,entitlement_id,period_id,expires_at FROM quota_grants WHERE id IN `, "", func(rows *sql.Rows) error {
		var id []byte
		g := new(chargeGrant)
		if err := rows.Scan(&id, &g.entitlement, &g.period, &g.expires); err != nil {
			return err
		}
		grants[string(id)] = g
		return nil
	})
	if err != nil {
		return err
	}
	pools := map[string][]any{}
	periods := map[string]*chargePeriod{}
	members := map[string][]any{}
	items := make([]chargeItem, len(lines))
	end := time.UnixMilli(batch.ToUnixMs).UTC()
	for i, l := range lines {
		plan := plans[string(l.EntitlementId)]
		if len(plan.project) != 16 {
			return ErrInvalid
		}
		at := end
		g := grants[string(l.QuotaGrantId)]
		if proxy {
			if g == nil || !bytes.Equal(g.entitlement, l.EntitlementId) {
				return ErrInvalid
			}
			if !at.Before(g.expires) {
				if batch.FromUnixMs >= g.expires.UnixMilli() || at.Sub(g.expires) > 5*time.Second {
					return ErrInvalid
				}
				at = time.UnixMilli(g.expires.UnixMilli() - 1).UTC()
			}
		}
		pool := stableID("quota/pool", hex.EncodeToString(plan.project), l.Metric)
		start := time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
		id := stablePeriodID(pool, start)
		if len(l.PeriodId) != 0 && !bytes.Equal(l.PeriodId, id) || proxy && !bytes.Equal(g.period, id) {
			return ErrInvalid
		}
		p := periods[string(id)]
		if p == nil {
			p = &chargePeriod{project: plan.project, pool: pool, id: id, metric: l.Metric, start: start}
			periods[string(id)] = p
		}
		member := string(l.EntitlementId) + string(id)
		if members[member] == nil {
			p.ceiling = max(p.ceiling, quotaBytes(plan.policy, l.Metric))
			hash := sha256.Sum256([]byte(plan.policy))
			pools[string(pool)] = []any{pool, plan.project, l.Metric, unitFor(l.Metric), hash[:]}
			members[member] = []any{plan.project, l.EntitlementId, id}
		}
		items[i] = chargeItem{period: p, grant: g, at: at}
	}
	poolIDs := slices.Sorted(maps.Keys(pools))
	periodIDs := slices.Sorted(maps.Keys(periods))
	var args []any
	for _, id := range poolIDs {
		args = append(args, pools[id]...)
	}
	if err = insertMany(ctx, tx, `INSERT INTO quota_pools(id,project_id,metric,unit_key,policy_digest) VALUES `,
		" ON DUPLICATE KEY UPDATE unit_key=VALUES(unit_key),policy_digest=VALUES(policy_digest)", 5, args); err != nil {
		return err
	}
	args = nil
	for _, id := range periodIDs {
		p := periods[id]
		args = append(args, p.id, p.pool, p.project, p.metric, p.start, p.start.AddDate(0, 1, 0), p.ceiling, 0, 0)
	}
	if err = insertMany(ctx, tx, `INSERT INTO quota_periods(id,pool_id,project_id,metric,start_at,end_at,ceiling,outstanding,consumed) VALUES `,
		" ON DUPLICATE KEY UPDATE ceiling=GREATEST(ceiling,VALUES(ceiling))", 9, args); err != nil {
		return err
	}
	if !proxy {
		args = nil
		for _, id := range slices.Sorted(maps.Keys(members)) {
			args = append(args, members[id]...)
		}
		if err = insertMany(ctx, tx, `INSERT INTO quota_members(project_id,entitlement_id,period_id) VALUES `, " ON DUPLICATE KEY UPDATE period_id=VALUES(period_id)", 3, args); err != nil {
			return err
		}
	}
	if err = lockCharges(ctx, tx, periods, periodIDs, grants, grantIDs, batch.AssignmentId); err != nil {
		return err
	}
	rates, err := loadRates(ctx, tx, poolIDs, end)
	if err != nil {
		return err
	}
	for i, l := range lines {
		item := &items[i]
		p := item.period
		num, den := uint64(1), uint64(1)
		for _, w := range rates[string(p.pool)] {
			if !item.at.Before(w.start) && item.at.Before(w.end) {
				num, den = w.num, w.den
				break
			}
		}
		// Round each individual line before summing, including free windows.
		item.billed, err = scaledUnits(l.Quantity, num, den)
		if err != nil || item.billed > math.MaxUint64-p.consumed-p.delta {
			return ErrInvalid
		}
		p.delta += item.billed
		if g := item.grant; g != nil {
			if item.billed > g.available-g.delta || p.delta > p.held {
				return ErrConflict
			}
			g.delta += item.billed
		}
	}
	if err = applyCharges(ctx, tx, periods, periodIDs, grants, grantIDs, proxy); err != nil {
		return err
	}
	return storeLines(ctx, tx, batch, lines, items)
}

func lockCharges(ctx context.Context, tx *sql.Tx, periods map[string]*chargePeriod, periodIDs []string,
	grants map[string]*chargeGrant, grantIDs []string, assignment []byte) error {
	n := 0
	err := queryIDs(ctx, tx, periodIDs, `SELECT id,consumed,ceiling,outstanding FROM quota_periods FORCE INDEX(PRIMARY) WHERE id IN `, " ORDER BY id FOR UPDATE", func(rows *sql.Rows) error {
		var id []byte
		var used, ceiling, held uint64
		if err := rows.Scan(&id, &used, &ceiling, &held); err != nil {
			return err
		}
		p := periods[string(id)]
		p.consumed, p.ceiling, p.held = used, ceiling, held
		n++
		return nil
	})
	if err != nil {
		return err
	}
	if n != len(periodIDs) {
		return ErrInvalid
	}
	n = 0
	err = queryIDs(ctx, tx, grantIDs, `SELECT id,assignment_id,period_id,entitlement_id,expires_at,reserved-consumed
 FROM quota_grants FORCE INDEX(PRIMARY) WHERE state='active' AND id IN `, " ORDER BY id FOR UPDATE", func(rows *sql.Rows) error {
		var id, owner, period, entitlement []byte
		var until time.Time
		var remaining uint64
		if err := rows.Scan(&id, &owner, &period, &entitlement, &until, &remaining); err != nil {
			return err
		}
		g := grants[string(id)]
		if !bytes.Equal(owner, assignment) || !bytes.Equal(g.period, period) || !bytes.Equal(g.entitlement, entitlement) || !g.expires.Equal(until) {
			return ErrInvalid
		}
		g.available = remaining
		n++
		return nil
	})
	if err != nil {
		return err
	}
	if n != len(grantIDs) {
		return ErrInvalid
	}
	return nil
}

func loadRates(ctx context.Context, tx *sql.Tx, poolIDs []string, end time.Time) (map[string][]rate, error) {
	rates := map[string][]rate{}
	for chunk := range slices.Chunk(poolIDs, chargeChunk) {
		args := make([]any, 0, len(chunk)+2)
		for _, id := range chunk {
			args = append(args, []byte(id))
		}
		args = append(args, end, end.Add(-5*time.Second-time.Millisecond))
		rows, err := tx.QueryContext(ctx, `SELECT pool_id,starts_at,ends_at,numerator,denominator FROM rate_windows
 WHERE pool_id IN (`+placeholders(len(chunk))+`) AND starts_at<=? AND ends_at>? ORDER BY revision DESC,starts_at DESC`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id []byte
			var r rate
			if err := rows.Scan(&id, &r.start, &r.end, &r.num, &r.den); err != nil {
				rows.Close()
				return nil, err
			}
			rates[string(id)] = append(rates[string(id)], r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return rates, nil
}

func applyCharges(ctx context.Context, tx *sql.Tx, periods map[string]*chargePeriod, periodIDs []string,
	grants map[string]*chargeGrant, grantIDs []string, proxy bool) error {
	// Set absolute totals only after validating the full batch against the
	// locked counters. The same transaction also inserts every immutable line.
	type periodTotal struct {
		ID                  string
		Used, Ceiling, Held uint64
	}
	totals := make([]periodTotal, 0, len(periodIDs))
	for _, key := range periodIDs {
		p := periods[key]
		if proxy {
			p.held -= p.delta
		}
		p.consumed += p.delta
		totals = append(totals, periodTotal{hex.EncodeToString(p.id), p.consumed, max(p.ceiling, p.consumed), p.held})
	}
	raw, err := json.Marshal(totals)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE quota_periods p JOIN JSON_TABLE(?, '$[*]' COLUMNS(
 id CHAR(32) PATH '$.ID',u BIGINT UNSIGNED PATH '$.Used',c BIGINT UNSIGNED PATH '$.Ceiling', h BIGINT UNSIGNED PATH '$.Held')) j
 ON p.id=UNHEX(j.id) SET p.consumed=j.u,p.ceiling=j.c,p.outstanding=j.h`, raw); err != nil {
		return err
	}
	if !proxy {
		return nil
	}
	type debit struct {
		ID     string
		Amount uint64
	}
	debits := make([]debit, 0, len(grantIDs))
	for _, id := range grantIDs {
		if g := grants[id]; g.delta > 0 {
			debits = append(debits, debit{hex.EncodeToString([]byte(id)), g.delta})
		}
	}
	if len(debits) == 0 {
		return nil
	}
	raw, err = json.Marshal(debits)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE quota_grants g JOIN JSON_TABLE(?, '$[*]' COLUMNS(
 id CHAR(32) PATH '$.ID',amount BIGINT UNSIGNED PATH '$.Amount')) j ON g.id=UNHEX(j.id)
 SET g.consumed=g.consumed+j.amount WHERE g.state='active' AND j.amount<=g.reserved-g.consumed`, raw)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(debits)) {
		return ErrConflict
	}
	return nil
}

func storeLines(ctx context.Context, tx *sql.Tx, batch *control.UsageBatch, lines []*control.UsageLine, items []chargeItem) error {
	for start := 0; start < len(lines); start += chargeChunk {
		args := make([]any, 0, 17*chargeChunk)
		for i := start; i < min(start+chargeChunk, len(lines)); i++ {
			line, item := lines[i], items[i]
			var principal, credential, generation, grant, endpoint any
			if item.grant != nil {
				principal, credential, generation, grant = line.PrincipalId, line.CredentialId, line.CredentialGeneration, line.QuotaGrantId
			}
			if len(line.EndpointId) != 0 {
				endpoint = line.EndpointId
			}
			args = append(args, batch.BatchId, i, item.period.project, line.EntitlementId, line.ResourceId, item.period.id,
				principal, credential, generation, grant, endpoint, line.Metric, line.UploadBytes, line.DownloadBytes, line.Quantity, item.billed, batch.AssignmentId)
		}
		if err := insertMany(ctx, tx, `INSERT INTO usage_lines
 (batch_id,line_no,project_id,entitlement_id,resource_id,period_id,principal_id,credential_id,generation,
 grant_id,endpoint_id,metric,upload_bytes,download_bytes,raw_quantity,billed_units,assignment_id) VALUES `, "", 17, args); err != nil {
			return err
		}
	}
	return nil
}
