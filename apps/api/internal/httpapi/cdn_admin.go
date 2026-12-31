package httpapi

import (
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/fleet"
)

// cdnMachine is the deliberately small selection view for CDN placement.
// Session ownership, lease timing, epoch and proxy assignment are not needed
// by an operator choosing a node.
type cdnMachine struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	FaultDomain string            `json:"fault_domain"`
	Lifecycle   string            `json:"lifecycle"`
	Inventory   *fleet.Inventory  `json:"inventory,omitempty"`
	Capacity    *fleet.Capacity   `json:"capacity,omitempty"`
	CDNCache    *fleet.CacheStats `json:"cdn_cache,omitempty"`
}

func cdnRuleProblem(err error) error {
	var rule *cdn.RuleError
	if errors.As(err, &rule) {
		return problem{409, rule.Code, rule.Detail}
	}
	return err
}

func (s *server) cdnCertificates(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.Certificate, error) {
		return s.CDN.AdminCertificatesPage(r.Context(), r.principal.ID, after, limit)
	}, func(cert cdn.Certificate) string { return cert.ID })
}

func (s *server) cdnMachines(r *request) (any, error) {
	if s.Fleet == nil {
		return nil, errors.New("machine inventory unavailable")
	}
	return rowPage(s, r, func(after string, limit int) ([]cdnMachine, error) {
		machines, err := s.Fleet.CDNMachines(r.Context(), after, limit)
		if err != nil {
			return nil, err
		}
		items := make([]cdnMachine, 0, len(machines))
		for _, machine := range machines {
			var cache *fleet.CacheStats
			for _, mod := range machine.Modules {
				if mod.Module == "cdn" && mod.CDNCache != nil {
					cache = mod.CDNCache
					break
				}
			}
			items = append(items, cdnMachine{
				ID: machine.ID, Name: machine.Name, FaultDomain: machine.FaultDomain,
				Lifecycle: machine.Lifecycle, Inventory: machine.Inventory, Capacity: machine.Capacity,
				CDNCache: cache,
			})
		}
		return items, nil
	}, func(machine cdnMachine) string { return machine.ID })
}

func (s *server) cdnCreateCertificate(r *request) (any, error) {
	var body struct {
		SHA256    string    `json:"sha256"`
		Label     string    `json:"label"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	certificate, err := s.CDN.CreateCertificate(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), cdn.CertificateInput{
			SHA256: body.SHA256, Label: body.Label, NotBefore: body.NotBefore, NotAfter: body.NotAfter,
		})
	return certificate, cdnRuleProblem(err)
}

func (s *server) cdnPlacement(r *request) (any, error) {
	placement, err := s.CDN.GetPlacement(r.Context(), r.principal.ID, r.PathValue("site"))
	return placement, cdnRuleProblem(err)
}

func (s *server) cdnPutPlacement(r *request) (any, error) {
	ifMatch, err := cdnIfMatch(r)
	if err != nil {
		return nil, err
	}
	var body struct {
		MachineID             string   `json:"machine_id"`
		CertificateSHA256     string   `json:"certificate_sha256"`
		PublicCacheTTLSeconds uint32   `json:"public_cache_ttl_seconds"`
		DeniedPaths           []string `json:"denied_paths"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	placement, err := s.CDN.PutPlacement(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("site"), r.Header.Get("Idempotency-Key"), ifMatch, cdn.PlacementInput{
			MachineID: body.MachineID, CertificateSHA256: body.CertificateSHA256,
			PublicCacheTTLSeconds: body.PublicCacheTTLSeconds, DeniedPaths: body.DeniedPaths,
		})
	return placement, cdnRuleProblem(err)
}

func (s *server) cdnCreateRelease(r *request) (any, error) {
	var body struct {
		CacheLimits *struct {
			MemoryMiB *uint32 `json:"memory_mib"`
			DiskMiB   *uint32 `json:"disk_mib"`
		} `json:"cache_limits"`
		Listen           string `json:"listen"`
		ExpiresInSeconds uint32 `json:"expires_in_seconds"`
		AutoRenew        bool   `json:"auto_renew"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	var limits *cdn.CacheLimits
	if l := body.CacheLimits; l != nil {
		if l.MemoryMiB == nil || l.DiskMiB == nil {
			return nil, problem{400, "invalid_cache_limits", "必须同时指定内存和磁盘缓存上限"}
		}
		limits = &cdn.CacheLimits{MemoryMiB: *l.MemoryMiB, DiskMiB: *l.DiskMiB}
	}
	status, err := s.CDN.PublishRelease(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("machine"), r.Header.Get("Idempotency-Key"), cdn.ReleaseInput{
			Listen: body.Listen, ExpiresInSeconds: body.ExpiresInSeconds, AutoRenew: body.AutoRenew, CacheLimits: limits,
		})
	return status, cdnRuleProblem(err)
}

func (s *server) cdnLatestRelease(r *request) (any, error) {
	status, err := s.CDN.LatestRelease(r.Context(), r.principal.ID, r.PathValue("machine"))
	return status, cdnRuleProblem(err)
}

func (s *server) cdnListReplicas(r *request) (any, error) {
	items, err := s.CDN.ListReplicas(r.Context(), r.principal.ID, r.PathValue("site"))
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) cdnReplicate(r *request) (any, error) {
	var body struct {
		MachineID             string   `json:"machine_id"`
		CertificateSHA256     string   `json:"certificate_sha256"`
		Listen                string   `json:"listen"`
		PublicCacheTTLSeconds uint32   `json:"public_cache_ttl_seconds"`
		DeniedPaths           []string `json:"denied_paths"`
		ExpiresInSeconds      uint32   `json:"expires_in_seconds"`
		AutoRenew             bool     `json:"auto_renew"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.Replicate(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("site"),
		r.Header.Get("Idempotency-Key"), cdn.ReplicaInput{
			MachineID: body.MachineID, CertificateSHA256: body.CertificateSHA256, Listen: body.Listen,
			PublicCacheTTLSeconds: body.PublicCacheTTLSeconds, DeniedPaths: body.DeniedPaths, ExpiresInSeconds: body.ExpiresInSeconds, AutoRenew: body.AutoRenew,
		})
}

func (s *server) cdnPublishReplicas(r *request) (any, error) {
	var body struct {
		ExpiresInSeconds uint32 `json:"expires_in_seconds"`
		AutoRenew        bool   `json:"auto_renew"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	items, err := s.CDN.PublishSiteReplicas(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("site"), r.Header.Get("Idempotency-Key"), body.ExpiresInSeconds, body.AutoRenew)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": items}, nil
}

func (s *server) cdnAdminWAFPolicies(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.WAFPolicyView, error) {
		return s.CDN.AdminWAFPoliciesPage(r.Context(), r.principal.ID, after, limit)
	}, func(policy cdn.WAFPolicyView) string { return policy.ID })
}

func (s *server) cdnAdminSiteWAF(r *request) (any, error) {
	binding, err := s.CDN.AdminSiteWAF(r.Context(), r.principal.ID, r.PathValue("site"))
	return binding, cdnRuleProblem(err)
}

func (s *server) cdnAdminSiteAnalytics(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.SiteUsage, error) {
		return s.CDN.AdminSiteAnalytics(r.Context(), r.principal.ID, r.PathValue("site"), after, limit+1)
	}, func(item cdn.SiteUsage) string { return item.Cursor })
}

func (s *server) cdnAdminSiteAccessLogs(r *request) (any, error) {
	return cdnOffsetPage(s, r, func(offset, limit int) ([]cdn.AccessLog, error) {
		return s.CDN.AdminSiteAccessLogs(r.Context(), r.principal.ID, r.PathValue("site"), offset, limit)
	})
}

func (s *server) cdnAdminSiteCacheSummary(r *request) (any, error) {
	summary, err := s.CDN.AdminSiteCacheSummary(r.Context(), r.principal.ID, r.PathValue("site"))
	return summary, cdnRuleProblem(err)
}

func (s *server) cdnAdminCacheJobs(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.CacheJob, error) {
		return s.CDN.AdminCacheJobs(r.Context(), r.principal.ID, r.PathValue("site"), after, limit)
	}, func(j cdn.CacheJob) string { return j.ID })
}

func (s *server) cdnAdminGrants(r *request) (any, error) {
	q := r.URL.Query()
	if len(q["search"]) > 1 {
		return nil, invalid
	}
	return rowPage(s, r, func(after string, limit int) ([]cdn.Grant, error) {
		return s.CDN.AdminGrants(r.Context(), r.principal.ID, q.Get("search"), after, limit)
	}, func(g cdn.Grant) string { return g.ID })
}
