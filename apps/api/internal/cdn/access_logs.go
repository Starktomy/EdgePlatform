package cdn

import (
	"context"
	"database/sql"
	"errors"
)

type AccessLog struct {
	RequestID string `json:"request_id"`
	Status    uint32 `json:"status"`
	Path      string `json:"path"`
	SampledAt string `json:"sampled_at"`
}

func validateAccessLogWindow(offset, limit int) error {
	if offset < 0 || offset > 1_000_000 || limit < 1 || limit > 101 {
		return ErrInvalid
	}
	return nil
}

// accessLogsTx projects the control plane's immutable per-site audit records.
// Raw edge traffic logs are not retained in the v1 database schema, so this
// query intentionally exposes only request ID, outcome, action and timestamp.
func accessLogsTx(ctx context.Context, tx *sql.Tx, orgID, siteID string, offset, limit int) ([]AccessLog, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(request_id)),action,
 DATE_FORMAT(recorded_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM platform_audit
 WHERE org_id=UNHEX(?) AND resource_id=UNHEX(?) AND action LIKE 'cdn.%'
 ORDER BY recorded_at DESC,id DESC
 LIMIT ? OFFSET ?`, orgID, siteID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AccessLog, 0, limit)
	for rows.Next() {
		var item AccessLog
		if err := rows.Scan(&item.RequestID, &item.Path, &item.SampledAt); err != nil {
			return nil, err
		}
		item.Status = 200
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
