package cdn

import (
	"context"
	"database/sql"
	"errors"
)

type AccessLog struct {
	RequestID      string `json:"request_id"`
	Status         uint32 `json:"status"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	DeliveredBytes uint64 `json:"delivered_bytes,string"`
	Cache          string `json:"cache"`
	DurationMillis uint32 `json:"duration_ms"`
	SampledAt      string `json:"sampled_at"`
}

func validateAccessLogWindow(offset, limit int) error {
	if offset < 0 || offset > 1_000_000 || limit < 1 || limit > 101 {
		return ErrInvalid
	}
	return nil
}

// accessLogsTx reads immutable access records that crossed the authenticated
// worker-to-node and node-to-control paths. Control-plane audits never enter
// this table and cannot be mistaken for user traffic.
func accessLogsTx(ctx context.Context, tx *sql.Tx, orgID, siteID string, offset, limit int) ([]AccessLog, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(l.request_id)),l.status,l.method,CAST(l.path AS CHAR),
 l.delivered_bytes,l.cache_state,l.duration_ms,DATE_FORMAT(l.sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM cdn_access_logs l JOIN cdn_access_batches b ON b.batch_id=l.batch_id
 JOIN cdn_sites s ON s.id=b.site_id JOIN projects p ON p.id=s.project_id
 WHERE b.site_id=UNHEX(?) AND p.org_id=UNHEX(?)
 ORDER BY l.sampled_at DESC,b.batch_id DESC,l.ordinal DESC
 LIMIT ? OFFSET ?`, siteID, orgID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AccessLog, 0, limit)
	for rows.Next() {
		var item AccessLog
		if err := rows.Scan(&item.RequestID, &item.Status, &item.Method, &item.Path, &item.DeliveredBytes,
			&item.Cache, &item.DurationMillis, &item.SampledAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) SiteAccessLogs(ctx context.Context, actor, project, siteID string, offset, limit int) ([]AccessLog, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || validateAccessLogWindow(offset, limit) != nil {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, false)
	if err != nil {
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
	return accessLogsTx(ctx, tx, projectAccess.orgID, siteID, offset, limit)
}

func (s *Service) AdminSiteAccessLogs(ctx context.Context, actor, siteID string, offset, limit int) ([]AccessLog, error) {
	if !validID(actor) || !validID(siteID) || validateAccessLogWindow(offset, limit) != nil {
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
	var orgID string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.org_id)) FROM cdn_sites s JOIN projects p ON p.id=s.project_id
 WHERE s.id=UNHEX(?)`, siteID).Scan(&orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return accessLogsTx(ctx, tx, orgID, siteID, offset, limit)
}

type SiteCacheSummary struct {
	TotalRequests  uint64 `json:"total_requests,string"`
	HitRequests    uint64 `json:"hit_requests,string"`
	MissRequests   uint64 `json:"miss_requests,string"`
	BypassRequests uint64 `json:"bypass_requests,string"`
	TotalBytes     uint64 `json:"total_bytes,string"`
	HitBytes       uint64 `json:"hit_bytes,string"`
	MissBytes      uint64 `json:"miss_bytes,string"`
	BypassBytes    uint64 `json:"bypass_bytes,string"`
}

// AdminSiteCacheSummary aggregates 24-hour request and byte cache hit statistics
// for a site from immutable access log batches.
func (s *Service) AdminSiteCacheSummary(ctx context.Context, actor, siteID string) (SiteCacheSummary, error) {
	if !validID(actor) || !validID(siteID) {
		return SiteCacheSummary{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return SiteCacheSummary{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return SiteCacheSummary{}, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?)`, siteID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteCacheSummary{}, ErrNotFound
	}
	if err != nil {
		return SiteCacheSummary{}, err
	}
	var out SiteCacheSummary
	err = tx.QueryRowContext(ctx, `SELECT
 COUNT(*),
 COALESCE(SUM(CASE WHEN l.cache_state='hit' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN l.cache_state='miss' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN l.cache_state='bypass' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(l.delivered_bytes),0),
 COALESCE(SUM(CASE WHEN l.cache_state='hit' THEN l.delivered_bytes ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN l.cache_state='miss' THEN l.delivered_bytes ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN l.cache_state='bypass' THEN l.delivered_bytes ELSE 0 END),0)
 FROM cdn_access_logs l JOIN cdn_access_batches b ON b.batch_id=l.batch_id
 WHERE b.site_id=UNHEX(?) AND l.sampled_at>=UTC_TIMESTAMP(6)-INTERVAL 1 DAY`, siteID).
		Scan(&out.TotalRequests, &out.HitRequests, &out.MissRequests, &out.BypassRequests,
			&out.TotalBytes, &out.HitBytes, &out.MissBytes, &out.BypassBytes)
	return out, err
}
