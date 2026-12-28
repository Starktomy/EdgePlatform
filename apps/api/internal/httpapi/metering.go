package httpapi

import (
	"strconv"

	"edge.local/platform/apps/api/internal/metering"
)

func (s *server) projectUsage(r *request) (any, error) {
	return s.usagePage(r, "", "")
}

func (s *server) projectProxyUsage(r *request) (any, error) {
	return s.usagePage(r, "", "proxy_")
}

func (s *server) adminProxyUsage(r *request) (any, error) {
	return s.usagePage(r, "admin", "proxy_")
}

func (s *server) usagePage(r *request, project, prefix string) (any, error) {
	pos, limit, err := s.pagination(r)
	if err != nil {
		return nil, err
	}
	offset := 0
	if pos != "" {
		offset, err = strconv.Atoi(pos)
		if err != nil || offset < 0 || offset > 1_000_000 {
			return nil, invalid
		}
	}
	var rows []metering.Usage
	if project == "admin" {
		rows, err = s.Metering.AdminUsage(r.Context(), prefix, offset, limit+1)
	} else {
		projectID := r.PathValue("project")
		rows, err = s.Metering.ProjectUsage(r.Context(), r.principal.ID, projectID, prefix, offset, limit+1)
	}
	if err != nil {
		return nil, err
	}
	result := map[string]any{"items": rows[:min(limit, len(rows))]}
	if len(rows) > limit {
		result["next_cursor"] = s.signCursor(r, strconv.Itoa(offset+limit))
	}
	return result, nil
}
