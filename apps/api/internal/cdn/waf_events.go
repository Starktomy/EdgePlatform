package cdn

import (
	"context"
	"database/sql"
	"errors"

	"edge.local/platform/apps/api/internal/cdnlogs"
)

type WAFEvent struct {
	RequestID string `json:"request_id"`
	PolicyID  string `json:"policy_id"`
	Priority  uint32 `json:"priority"`
	Decision  string `json:"decision"`
	Status    uint32 `json:"status"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	SampledAt string `json:"sampled_at"`
}
type WAFStat struct {
	PolicyID string `json:"policy_id"`
	Priority uint32 `json:"priority"`
	Decision string `json:"decision"`
	Hits     uint64 `json:"hits,string"`
}

// Staff and customers have separate authorization paths. A customer must
// own the exact site in the selected project, even within the same organization.
func (s *Service) readWAF(ctx context.Context, actor, project, site string, offset, limit int) (*sql.Tx, error) {
	if !validID(actor) || !validID(site) || validateAccessLogWindow(offset, limit) != nil {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	if project == "" {
		err = authorizeStaff(ctx, tx, actor, false)
	} else {
		_, err = authorizeProject(ctx, tx, actor, project, false)
	}
	if err == nil {
		var actual string
		err = tx.QueryRowContext(ctx, "SELECT LOWER(HEX(project_id)) FROM cdn_sites WHERE id=UNHEX(?)", site).Scan(&actual)
		if errors.Is(err, sql.ErrNoRows) || err == nil && project != "" && actual != project {
			err = ErrNotFound
		}
	}
	if err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Service) WAFEvents(ctx context.Context, actor, project, site string, offset, limit int) ([]WAFEvent, error) {
	tx, err := s.readWAF(ctx, actor, project, site, offset, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.request_id)),LOWER(HEX(e.policy_id)),e.priority,e.decision,
 l.status,l.method,CAST(l.path AS CHAR),DATE_FORMAT(e.sampled_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM cdn_waf_events e JOIN cdn_access_logs l ON l.request_id=e.request_id
 WHERE e.site_id=UNHEX(?) ORDER BY e.sampled_at DESC,e.request_id DESC,e.priority DESC LIMIT ? OFFSET ?`, site, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WAFEvent, 0, limit)
	for rows.Next() {
		var item WAFEvent
		if err := rows.Scan(&item.RequestID, &item.PolicyID, &item.Priority, &item.Decision, &item.Status, &item.Method, &item.Path, &item.SampledAt); err != nil {
			return nil, err
		}
		item.Path = cdnlogs.RedactPath(item.Path)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) WAFStats(ctx context.Context, actor, project, site string, offset, limit int) ([]WAFStat, error) {
	tx, err := s.readWAF(ctx, actor, project, site, offset, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(policy_id)),priority,decision,COUNT(*) AS hits
 FROM cdn_waf_events WHERE site_id=UNHEX(?) AND sampled_at BETWEEN UTC_TIMESTAMP(6)-INTERVAL 1 DAY AND UTC_TIMESTAMP(6)
 GROUP BY policy_id,priority,decision ORDER BY hits DESC,policy_id,priority,decision LIMIT ? OFFSET ?`, site, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WAFStat, 0, limit)
	for rows.Next() {
		var item WAFStat
		if err := rows.Scan(&item.PolicyID, &item.Priority, &item.Decision, &item.Hits); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
