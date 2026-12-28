package cdn

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type SiteUsage struct {
	Metric    string `json:"metric"`
	Unit      string `json:"unit"`
	Raw       string `json:"raw"`
	Billed    string `json:"billed"`
	SampledAt string `json:"sampled_at"`
}

func siteAnalyticsTx(ctx context.Context, tx *sql.Tx, project, siteID string, offset, limit int) ([]SiteUsage, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ul.metric,q.unit_key,
 COALESCE(CAST(SUM(ul.raw_quantity) AS CHAR),'0'),COALESCE(CAST(SUM(ul.billed_units) AS CHAR),'0'),MAX(ub.end_ms)
 FROM usage_lines ul
 JOIN usage_batches ub ON ub.id=ul.batch_id AND ub.assignment_id=ul.assignment_id
 JOIN quota_periods qp ON qp.id=ul.period_id
 JOIN quota_pools q ON q.id=qp.pool_id
 WHERE ul.project_id=UNHEX(?) AND ul.resource_id=UNHEX(?) AND ul.metric LIKE 'cdn_%'
 GROUP BY ub.id,ul.metric,q.unit_key
 ORDER BY MAX(ub.end_ms) DESC,ub.id DESC,ul.metric ASC
 LIMIT ? OFFSET ?`, project, siteID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SiteUsage, 0, limit)
	for rows.Next() {
		var item SiteUsage
		var sampledAt int64
		if err := rows.Scan(&item.Metric, &item.Unit, &item.Raw, &item.Billed, &sampledAt); err != nil {
			return nil, err
		}
		item.SampledAt = time.UnixMilli(sampledAt).UTC().Format("2006-01-02T15:04:05.000000Z")
		out = append(out, item)
	}
	return out, rows.Err()
}

func validateAnalyticsWindow(offset, limit int) error {
	if offset < 0 || offset > 1_000_000 || limit < 1 || limit > 101 {
		return ErrInvalid
	}
	return nil
}

// SiteAnalytics returns immutable CDN meter records for one tenant-owned site.
func (s *Service) SiteAnalytics(ctx context.Context, actor, project, siteID string, offset, limit int) ([]SiteUsage, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || validateAnalyticsWindow(offset, limit) != nil {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return nil, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return siteAnalyticsTx(ctx, tx, project, siteID, offset, limit)
}

// AdminSiteAnalytics exposes the same immutable meter projection to CDN staff.
func (s *Service) AdminSiteAnalytics(ctx context.Context, actor, siteID string, offset, limit int) ([]SiteUsage, error) {
	if !validID(actor) || !validID(siteID) || validateAnalyticsWindow(offset, limit) != nil {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	var project string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(project_id)) FROM cdn_sites WHERE id=UNHEX(?)`, siteID).Scan(&project)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return siteAnalyticsTx(ctx, tx, project, siteID, offset, limit)
}
