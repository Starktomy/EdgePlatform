package cdn

import (
	"context"
	"database/sql"
	"errors"

	"edge.local/platform/apps/api/internal/metering"
)

type SiteUsage struct {
	Cursor    string `json:"-"`
	Metric    string `json:"metric"`
	Unit      string `json:"unit"`
	Raw       string `json:"raw"`
	Billed    string `json:"billed"`
	SampledAt string `json:"sampled_at"`
}

func siteAnalyticsTx(ctx context.Context, tx *sql.Tx, siteID, after string, limit int) ([]SiteUsage, error) {
	rows, err := metering.SiteUsageTx(ctx, tx, siteID, after, limit)
	if errors.Is(err, metering.ErrInvalid) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	out := make([]SiteUsage, 0, len(rows))
	for _, row := range rows {
		out = append(out, SiteUsage{Cursor: row.Cursor, Metric: row.Metric, Unit: row.Unit, Raw: row.Raw, Billed: row.Billed, SampledAt: row.SampledAt.UTC().Format("2006-01-02T15:04:05.000000Z")})
	}
	return out, nil
}

// SiteAnalytics returns immutable CDN meter records for one tenant-owned site.
func (s *Service) SiteAnalytics(ctx context.Context, actor, project, siteID, after string, limit int) ([]SiteUsage, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || limit < 1 || limit > 101 {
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
	return siteAnalyticsTx(ctx, tx, siteID, after, limit)
}

// AdminSiteAnalytics exposes the same immutable meter projection to CDN staff.
func (s *Service) AdminSiteAnalytics(ctx context.Context, actor, siteID, after string, limit int) ([]SiteUsage, error) {
	if !validID(actor) || !validID(siteID) || limit < 1 || limit > 101 {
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
	return siteAnalyticsTx(ctx, tx, siteID, after, limit)
}
