package httpapi

import (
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
	return rowPage(s, r, func(after string, limit int) ([]metering.Usage, error) {
		if project == "admin" {
			return s.Metering.AdminUsage(r.Context(), prefix, after, limit+1)
		}
		return s.Metering.ProjectUsage(r.Context(), r.principal.ID, r.PathValue("project"), prefix, after, limit+1)
	}, func(v metering.Usage) string { return v.Cursor })
}
