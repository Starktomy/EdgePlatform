package metering

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrDenied   = errors.New("metering denied")
	ErrNotFound = errors.New("metering not found")
)

type Usage struct {
	Metric    string    `json:"metric"`
	Unit      string    `json:"unit"`
	Raw       string    `json:"raw"`
	Billed    string    `json:"billed"`
	SampledAt time.Time `json:"sampled_at"`
}

// ProjectUsage returns immutable batch totals for a customer project. Prefix
// is empty for all project usage and "proxy_" for the proxy-specific view.
func (s *Service) ProjectUsage(ctx context.Context, actor, project, prefix string, offset, limit int) ([]Usage, error) {
	if s == nil || s.db == nil || len(actor) != 32 || len(project) != 32 || limit < 1 || limit > 101 || offset < 0 || offset > 1_000_000 {
		return nil, ErrInvalid
	}
	if !validMetricPrefix(prefix) {
		return nil, ErrInvalid
	}
	var readable bool
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT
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
	return s.queryUsage(ctx, `ul.project_id=UNHEX(?)`, []any{project}, prefix, offset, limit)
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

func (s *Service) AdminUsage(ctx context.Context, prefix string, offset, limit int) ([]Usage, error) {
	if s == nil || s.db == nil || limit < 1 || limit > 101 || offset < 0 || offset > 1_000_000 || !validMetricPrefix(prefix) {
		return nil, ErrInvalid
	}
	return s.queryUsage(ctx, `1=1`, nil, prefix, offset, limit)
}

func validMetricPrefix(prefix string) bool {
	switch prefix {
	case "", "proxy_", "cdn_":
		return true
	default:
		return false
	}
}

func (s *Service) queryUsage(ctx context.Context, where string, args []any, prefix string, offset, limit int) ([]Usage, error) {
	if prefix != "" {
		where += ` AND ul.metric LIKE ?`
		args = append(args, prefix+"%")
	}
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, `SELECT ul.metric, q.unit_key,
 COALESCE(CAST(SUM(ul.raw_quantity) AS CHAR),'0'), COALESCE(CAST(SUM(ul.billed_units) AS CHAR),'0'), MAX(ub.end_ms)
 FROM usage_lines ul
 JOIN usage_batches ub ON ub.id=ul.batch_id AND ub.assignment_id=ul.assignment_id
 JOIN quota_periods qp ON qp.id=ul.period_id
 JOIN quota_pools q ON q.id=qp.pool_id
 WHERE `+where+`
 GROUP BY ub.id, ul.metric, q.unit_key
 ORDER BY MAX(ub.end_ms) DESC, ub.id DESC, ul.metric ASC
 LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Usage, 0, limit)
	for rows.Next() {
		var item Usage
		var sampled int64
		if err := rows.Scan(&item.Metric, &item.Unit, &item.Raw, &item.Billed, &sampled); err != nil {
			return nil, err
		}
		item.SampledAt = time.UnixMilli(sampled).UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}
