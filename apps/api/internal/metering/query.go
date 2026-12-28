package metering

import (
	"context"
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
