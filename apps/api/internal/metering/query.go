package metering

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

var (
	ErrDenied   = errors.New("metering denied")
	ErrNotFound = errors.New("metering not found")
)

type Usage struct {
	Cursor    string    `json:"-"`
	Metric    string    `json:"metric"`
	Unit      string    `json:"unit"`
	Raw       string    `json:"raw"`
	Billed    string    `json:"billed"`
	SampledAt time.Time `json:"sampled_at"`
}

// ProjectUsage returns immutable batch totals for a customer project. Prefix
// is empty for all project usage and "proxy_" for the proxy-specific view.
func (s *Service) ProjectUsage(ctx context.Context, actor, project, prefix, after string, limit int) ([]Usage, error) {
	if s == nil || s.db == nil || len(actor) != 32 || len(project) != 32 || limit < 1 || limit > 101 {
		return nil, ErrInvalid
	}
	if !validMetricPrefix(prefix) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var readable bool
	var exists bool
	err = tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM projects WHERE id=UNHEX(?)),
 EXISTS(SELECT 1 FROM projects p
  JOIN memberships m ON m.org_id=p.org_id AND m.audience='customer' AND m.user_id=UNHEX(?)
  JOIN identities i ON i.id=m.user_id AND i.audience=m.audience AND i.state='active'
  WHERE p.id=UNHEX(?) AND (m.role_key IN ('owner','admin') OR
   EXISTS(SELECT 1 FROM project_roles r WHERE r.org_id=p.org_id AND r.project_id=p.id AND r.user_id=m.user_id)))`,
		project, actor, project).Scan(&exists, &readable)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	if !readable {
		return nil, ErrNotFound
	}
	return queryUsage(ctx, tx, "project", project, prefix, after, limit)
}

type QuotaBreakdown struct {
	EntitlementID            string `json:"entitlement_id"`
	PoolKey                  string `json:"pool_key"`
	Unit                     string `json:"unit"`
	LimitUnits               string `json:"limit_units"`
	ConsumedUnits            string `json:"consumed_units"`
	ReservedUnits            string `json:"reserved_units"`
	AvailableUnits           string `json:"available_units"`
	EntitlementReservedUnits string `json:"entitlement_reserved_units"`
}

// Limit, consumption, reservation and availability describe the shared project
// pool. The entitlement subtotal also includes expired grants awaiting proof.
func (s *Service) AdminQuotaBreakdown(ctx context.Context, entitlementID string) (QuotaBreakdown, error) {
	if s == nil || s.db == nil || len(entitlementID) != 32 {
		return QuotaBreakdown{}, ErrInvalid
	}
	var out QuotaBreakdown
	out.EntitlementID = entitlementID
	err := s.db.QueryRowContext(ctx, `SELECT q.metric,q.unit_key,
 qp.ceiling,qp.consumed,qp.outstanding,qp.ceiling-qp.consumed-qp.outstanding,
 COALESCE((SELECT SUM(g.reserved-g.consumed) FROM quota_grants g
 WHERE g.project_id=qm.project_id AND g.period_id=qm.period_id AND g.entitlement_id=qm.entitlement_id
 AND g.state='active'),0)
 FROM entitlements e
 JOIN quota_members qm ON qm.project_id=e.project_id AND qm.entitlement_id=e.id
 JOIN quota_periods qp ON qp.id=qm.period_id AND qp.project_id=qm.project_id
 JOIN quota_pools q ON q.id=qp.pool_id AND q.project_id=qp.project_id AND q.metric=qp.metric
 WHERE e.id=UNHEX(?) AND qp.metric='proxy_transfer'
 AND qp.start_at<=UTC_TIMESTAMP(6) AND qp.end_at>UTC_TIMESTAMP(6)
 ORDER BY qp.start_at DESC,qp.id LIMIT 1`, entitlementID).
		Scan(&out.PoolKey, &out.Unit, &out.LimitUnits, &out.ConsumedUnits, &out.ReservedUnits, &out.AvailableUnits, &out.EntitlementReservedUnits)
	if errors.Is(err, sql.ErrNoRows) {
		return QuotaBreakdown{}, ErrNotFound
	}
	return out, err
}

func (s *Service) AdminUsage(ctx context.Context, prefix, after string, limit int) ([]Usage, error) {
	if s == nil || s.db == nil || limit < 1 || limit > 101 || !validMetricPrefix(prefix) {
		return nil, ErrInvalid
	}
	return queryUsage(ctx, s.db, "admin", strings.Repeat("0", 32), prefix, after, limit)
}

func validMetricPrefix(prefix string) bool {
	switch prefix {
	case "", "proxy_", "cdn_":
		return true
	default:
		return false
	}
}

// IndexUsageBatch writes all three views in the same transaction as the
// immutable lines. The migration backfills the same grouping for older batches.
func IndexUsageBatch(ctx context.Context, tx *sql.Tx, batchID []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO usage_totals(scope_type,scope_id,end_ms,batch_id,metric,unit_key,raw_quantity,billed_units)
SELECT s.kind,CASE s.kind WHEN 'admin' THEN UNHEX(REPEAT('00',16))
 WHEN 'project' THEN ul.project_id ELSE ul.resource_id END AS target,
 b.end_ms,ul.batch_id,ul.metric,p.unit_key,SUM(ul.raw_quantity),SUM(ul.billed_units)
FROM usage_lines ul JOIN usage_batches b ON b.id=ul.batch_id
JOIN quota_periods qp ON qp.id=ul.period_id JOIN quota_pools p ON p.id=qp.pool_id
CROSS JOIN (SELECT 'admin' AS kind UNION ALL SELECT 'project' UNION ALL SELECT 'site') s
WHERE ul.batch_id=? AND (s.kind<>'site' OR LEFT(ul.metric,4)='cdn_')
GROUP BY s.kind,target,b.end_ms,ul.batch_id,ul.metric,p.unit_key`, batchID)
	return err
}

// SiteUsageTx requires the caller to authorize the site within this transaction.
func SiteUsageTx(ctx context.Context, tx *sql.Tx, siteID, after string, limit int) ([]Usage, error) {
	return queryUsage(ctx, tx, "site", siteID, "cdn_", after, limit)
}

// The signed HTTP cursor has room for 24 bytes before base64 encoding.
// Milliseconds use 56 bits. The remaining byte identifies a metric, with
// stable codes independent of the lexical query order.
var usageMetrics = []string{"proxy_transfer", "cdn_delivery", "cdn_bandwidth_sample", "cdn_request"}

func usageCursor(sampled int64, id []byte, metric string) (string, error) {
	index := slices.Index(usageMetrics, metric)
	if index < 0 || len(id) != 16 || sampled <= 0 || sampled >= 1<<56 {
		return "", ErrInvalid
	}
	var pos [24]byte
	binary.BigEndian.PutUint64(pos[:8], uint64(sampled)<<8|uint64(index))
	copy(pos[8:], id)
	return base64.RawURLEncoding.EncodeToString(pos[:]), nil
}

type usageReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func queryUsage(ctx context.Context, db usageReader, scope, id, prefix, after string, limit int) ([]Usage, error) {
	target, err := hex.DecodeString(id)
	if err != nil || len(target) != 16 || limit < 1 || limit > 101 || !validMetricPrefix(prefix) {
		return nil, ErrInvalid
	}
	query := `SELECT metric,unit_key,raw_quantity,billed_units,end_ms,batch_id FROM usage_totals
 WHERE scope_type=? AND scope_id=?`
	args := []any{scope, target}
	if prefix != "" {
		query += " AND family=?"
		args = append(args, strings.TrimSuffix(prefix, "_"))
	}
	if after != "" {
		pos, err := base64.RawURLEncoding.DecodeString(after)
		if err != nil || len(pos) != 24 || int(pos[7]) >= len(usageMetrics) {
			return nil, ErrInvalid
		}
		metric := usageMetrics[pos[7]]
		sampled := binary.BigEndian.Uint64(pos[:8]) >> 8
		if sampled == 0 || !strings.HasPrefix(metric, prefix) {
			return nil, ErrInvalid
		}
		query += " AND (end_ms<? OR (end_ms=? AND (batch_id<? OR (batch_id=? AND metric<?))))"
		args = append(args, sampled, sampled, pos[8:], pos[8:], metric)
	}
	rows, err := db.QueryContext(ctx, query+" ORDER BY end_ms DESC,batch_id DESC,metric DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Usage, 0, limit)
	for rows.Next() {
		var item Usage
		var sampled int64
		var batch []byte
		if err := rows.Scan(&item.Metric, &item.Unit, &item.Raw, &item.Billed, &sampled, &batch); err != nil {
			return nil, err
		}
		item.SampledAt = time.UnixMilli(sampled).UTC()
		item.Cursor, err = usageCursor(sampled, batch, item.Metric)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
