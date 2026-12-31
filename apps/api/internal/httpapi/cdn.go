package httpapi

import (
	"strconv"

	"edge.local/platform/apps/api/internal/cdn"
)

func (s *server) cdnSiteOperations(r *request) cdn.SiteOperations {
	if s.Audience == Staff {
		return s.CDN.StaffSites(r.principal.ID)
	}
	return s.CDN.ProjectSites(r.principal.ID, r.PathValue("project"))
}

func (s *server) cdnSites(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.Site, error) {
		return s.CDN.SitesPage(r.Context(), r.principal.ID, r.PathValue("project"), after, limit)
	}, func(site cdn.Site) string { return site.ID })
}

func (s *server) cdnCreateSite(r *request) (any, error) {
	var body struct {
		EntitlementID string `json:"entitlement_id"`
		Domain        string `json:"domain"`
		Origins       []struct {
			Scheme     string `json:"scheme"`
			Host       string `json:"host"`
			HostHeader string `json:"host_header"`
			Port       uint32 `json:"port"`
			Weight     uint32 `json:"weight"`
			TLSName    string `json:"tls_name"`
		} `json:"origins"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	origins := make([]cdn.OriginInput, len(body.Origins))
	for i, origin := range body.Origins {
		origins[i] = cdn.OriginInput{Scheme: origin.Scheme, Host: origin.Host, HostHeader: origin.HostHeader, Port: origin.Port, Weight: origin.Weight, TLSName: origin.TLSName}
	}
	return s.cdnSiteOperations(r).CreateSite(cdn.WithRequestID(r.Context(), r.requestID), r.Header.Get("Idempotency-Key"), cdn.CreateSiteInput{
		EntitlementID: body.EntitlementID, Domain: body.Domain, Origins: origins,
	})
}

func (s *server) cdnSite(r *request) (any, error) {
	return s.cdnSiteOperations(r).GetSite(r.Context(), r.PathValue("site"))
}

func cdnIfMatch(r *request) (string, error) {
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") == "" {
		return "", problem{428, "precondition_required", "缺少站点版本条件"}
	}
	return r.Header.Get("If-Match"), nil
}

func cdnChange(r *request, change cdn.Change) map[string]string {
	return map[string]string{
		"request_id": r.requestID, "status": "updated", "resource_id": change.SiteID,
		"revision": strconv.FormatUint(change.Revision, 10),
	}
}

func (s *server) cdnUpdateSite(r *request) (any, error) {
	ifMatch, err := cdnIfMatch(r)
	if err != nil {
		return nil, err
	}
	var body struct {
		Label   *string `json:"label"`
		Enabled *bool   `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	change, err := s.cdnSiteOperations(r).UpdateSite(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), ifMatch,
		cdn.UpdateSiteInput{Label: body.Label, Enabled: body.Enabled})
	if err != nil {
		return nil, err
	}
	return cdnChange(r, change), nil
}

func (s *server) cdnAddDomain(r *request) (any, error) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.cdnSiteOperations(r).AddDomain(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.Domain)
}

func (s *server) cdnVerifyDomain(r *request) (any, error) {
	var body struct {
		ClaimID string `json:"claim_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.cdnSiteOperations(r).VerifyDomain(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), body.ClaimID)
}

func (s *server) cdnPutOrigins(r *request) (any, error) {
	ifMatch, err := cdnIfMatch(r)
	if err != nil {
		return nil, err
	}
	var body struct {
		Origins []struct {
			Scheme     string `json:"scheme"`
			Host       string `json:"host"`
			HostHeader string `json:"host_header"`
			Port       uint32 `json:"port"`
			Weight     uint32 `json:"weight"`
			TLSName    string `json:"tls_name"`
		} `json:"origins"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	origins := make([]cdn.OriginInput, len(body.Origins))
	for i, origin := range body.Origins {
		origins[i] = cdn.OriginInput{Scheme: origin.Scheme, Host: origin.Host, HostHeader: origin.HostHeader, Port: origin.Port, Weight: origin.Weight, TLSName: origin.TLSName}
	}
	change, err := s.cdnSiteOperations(r).UpdateOrigins(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), ifMatch, origins)
	if err != nil {
		return nil, err
	}
	return cdnChange(r, change), nil
}

func (s *server) cdnVersions(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.Version, error) {
		return s.cdnSiteOperations(r).VersionsPage(r.Context(), r.PathValue("site"), after, limit)
	}, func(v cdn.Version) string { return v.Revision })
}

func (s *server) cdnSiteDeployment(r *request) (any, error) {
	return s.cdnSiteOperations(r).DeploymentStatus(r.Context(), r.PathValue("site"))
}

func (s *server) cdnSiteRegions(r *request) (any, error) {
	items, err := s.CDN.SiteRegions(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"))
	if err != nil {
		return nil, cdnRuleProblem(err)
	}
	return page(s, r, items)
}

func (s *server) cdnPublishSite(r *request) (any, error) {
	var body struct {
		Revision string `json:"revision"`
		Digest   string `json:"digest"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	job, err := s.cdnSiteOperations(r).PublishSite(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.Revision, body.Digest)
	return accepted(job), cdnRuleProblem(err)
}

func (s *server) cdnRollbackSite(r *request) (any, error) {
	var body struct {
		TargetRevision string `json:"target_revision"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var expected uint64
	if s.Audience == Staff {
		revision, err := requiredRevision(r, cdn.ErrPrecondition)
		if err != nil {
			return nil, err
		}
		expected = revision
	}
	job, err := s.cdnSiteOperations(r).RollbackSite(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.TargetRevision, expected)
	return accepted(job), cdnRuleProblem(err)
}

func (s *server) cdnPrefetch(r *request) (any, error) {
	var body struct {
		Paths []string `json:"paths"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	job, err := s.cdnSiteOperations(r).Prefetch(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.Paths)
	return accepted(job), cdnRuleProblem(err)
}

func cdnOffsetPage[T any](s *server, r *request, fetch func(offset, limit int) ([]T, error)) (any, error) {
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
	rows, err := fetch(offset, limit+1)
	if err != nil {
		return nil, cdnRuleProblem(err)
	}
	if rows == nil {
		rows = []T{}
	}
	result := map[string]any{"items": rows[:min(limit, len(rows))]}
	if len(rows) > limit {
		result["next_cursor"] = s.signCursor(r, strconv.Itoa(offset+limit))
	}
	return result, nil
}

func (s *server) cdnSiteAnalytics(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.SiteUsage, error) {
		return s.CDN.SiteAnalytics(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"), after, limit+1)
	}, func(item cdn.SiteUsage) string { return item.Cursor })
}

func (s *server) cdnSiteAccessLogs(r *request) (any, error) {
	return cdnOffsetPage(s, r, func(offset, limit int) ([]cdn.AccessLog, error) {
		return s.CDN.SiteAccessLogs(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"), offset, limit)
	})
}

func (s *server) cdnProjectWAFPolicies(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.WAFPolicyView, error) {
		return s.CDN.ProjectWAFPoliciesPage(r.Context(), r.principal.ID, r.PathValue("project"), after, limit)
	}, func(policy cdn.WAFPolicyView) string { return policy.ID })
}

func (s *server) cdnSiteWAF(r *request) (any, error) {
	binding, err := s.CDN.GetSiteWAF(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"))
	return binding, cdnRuleProblem(err)
}

func (s *server) cdnAdminSites(r *request) (any, error) {
	q := r.URL.Query()
	if len(q["search"]) > 1 || len(q["state"]) > 1 {
		return nil, invalid
	}
	return rowPage(s, r, func(after string, limit int) ([]cdn.Site, error) {
		return s.CDN.SearchAdminSites(r.Context(), r.principal.ID, q.Get("search"), q.Get("state"), after, limit)
	}, func(site cdn.Site) string { return site.ID })
}

func (s *server) cdnAdminPools(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.Pool, error) {
		return s.CDN.AdminPoolsPage(r.Context(), r.principal.ID, after, limit)
	}, func(pool cdn.Pool) string { return pool.ID })
}

func (s *server) cdnCreatePool(r *request) (any, error) {
	var body struct {
		Name   string `json:"name"`
		Region string `json:"region"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.CreatePool(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), body.Name, body.Region)
}

func (s *server) cdnPurge(r *request) (any, error) {
	var body struct {
		Paths []string `json:"paths"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	job, err := s.cdnSiteOperations(r).Purge(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.Paths)
	if s.Audience == Staff {
		return job, cdnRuleProblem(err)
	}
	return job, err
}

func (s *server) cdnCreateWAFPolicy(r *request) (any, error) {
	var body struct {
		Name  string          `json:"name"`
		Mode  string          `json:"mode"`
		Rules []cdn.RuleInput `json:"rules"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.CreateWAFPolicy(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), body.Name, body.Mode, body.Rules)
}

func (s *server) cdnPutWAF(r *request) (any, error) {
	ifMatch, err := cdnIfMatch(r)
	if err != nil {
		return nil, err
	}
	var body struct {
		PolicyID string `json:"policy_id"`
		Mode     string `json:"mode"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.cdnSiteOperations(r).PutSiteWAF(cdn.WithRequestID(r.Context(), r.requestID), r.PathValue("site"), r.Header.Get("Idempotency-Key"), ifMatch, body.PolicyID, body.Mode)
}

func (s *server) cdnDNSConnections(r *request) (any, error) {
	items, err := s.CDN.ListDNSConnections(r.Context(), r.principal.ID, r.PathValue("project"))
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) cdnCreateDNSConnection(r *request) (any, error) {
	var body cdn.DNSConnectionInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.CreateDNSConnection(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.Header.Get("Idempotency-Key"), body)
}

func (s *server) cdnApplyDNSRecord(r *request) (any, error) {
	var body struct {
		ConnectionID string `json:"connection_id"`
		cdn.DNSRecordInput
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.ApplyDNSRecord(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), body.ConnectionID, r.Header.Get("Idempotency-Key"), body.DNSRecordInput)
}

func (s *server) cdnSiteCertificates(r *request) (any, error) {
	items, err := s.CDN.SiteCertificates(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"))
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) cdnIssueCertificate(r *request) (any, error) {
	var body struct {
		ClaimID      string `json:"claim_id"`
		Method       string `json:"method"`
		ConnectionID string `json:"connection_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Method != "acme" {
		return nil, problem{409, "unsupported_certificate_method", "当前仅支持 DNS-01 ACME 自动签发"}
	}
	return s.CDN.CreateACMEOrder(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.PathValue("site"), body.ClaimID, body.ConnectionID, r.Header.Get("Idempotency-Key"))
}

func (s *server) cdnWAFEvents(r *request) (any, error) {
	return cdnOffsetPage(s, r, func(offset, limit int) ([]cdn.WAFEvent, error) {
		return s.CDN.WAFEvents(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"), offset, limit)
	})
}

func (s *server) cdnWAFStats(r *request) (any, error) {
	return cdnOffsetPage(s, r, func(offset, limit int) ([]cdn.WAFStat, error) {
		return s.CDN.WAFStats(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"), offset, limit)
	})
}
