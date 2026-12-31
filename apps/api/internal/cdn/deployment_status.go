package cdn

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

// SiteDeploymentStatus is the customer-safe projection of a site's placement
// and latest machine release. It never exposes machine identifiers, certificate
// fingerprints, listener addresses, or raw release manifests.
type SiteDeploymentStatus struct {
	SiteRevision      string `json:"site_revision"`
	State             string `json:"state"`
	PlacementRevision string `json:"placement_revision,omitempty"`
	ReleaseRevision   string `json:"release_revision,omitempty"`
	ErrorCode         string `json:"error_code,omitempty"`
	ExpiresAt         string `json:"expires_at,omitempty"`
}

func containsSite(raw, siteID []byte, revision uint64, namespace, certificate []byte, ttl uint32, paths []string) (contains, current bool, err error) {
	if len(raw) == 0 {
		return false, false, nil
	}
	var manifest artifact.Manifest
	if err = proto.Unmarshal(raw, &manifest); err != nil {
		return false, false, err
	}
	if manifest.GetCdn() == nil {
		return false, false, ErrInvalid
	}
	for _, site := range manifest.GetCdn().Sites {
		if bytes.Equal(site.Id, siteID) {
			return true, site.Revision == revision && bytes.Equal(site.CacheNamespace, namespace) &&
				bytes.Equal(site.CertificateSha256, certificate) && site.PublicCacheTtlSeconds == ttl &&
				slices.Equal(site.DeniedPaths, paths), nil
		}
	}
	return false, false, nil
}

// SiteDeploymentStatus reconciles a tenant-owned site with the latest complete
// machine release. A verified release for a different site version remains
// pending until the operator publishes the current snapshot.
func (s *Service) SiteDeploymentStatus(ctx context.Context, actor, project, siteID string) (SiteDeploymentStatus, error) {
	return s.ProjectSites(actor, project).DeploymentStatus(ctx, siteID)
}

func (op SiteOperations) DeploymentStatus(ctx context.Context, siteID string) (SiteDeploymentStatus, error) {
	if !validID(op.actor) || !validID(siteID) {
		return SiteDeploymentStatus{}, ErrInvalid
	}
	tx, err := op.service.begin(ctx, false)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	defer tx.Rollback()
	project, _, err := op.authorize(ctx, tx, siteID, false)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	if site.ProjectID != project {
		return SiteDeploymentStatus{}, ErrNotFound
	}
	return siteDeploymentStatusTx(ctx, tx, site)
}

func siteDeploymentStatusTx(ctx context.Context, tx *sql.Tx, site Site) (SiteDeploymentStatus, error) {
	siteRevision, err := strconv.ParseUint(site.Revision, 10, 64)
	if err != nil {
		return SiteDeploymentStatus{}, ErrInvalid
	}
	status := SiteDeploymentStatus{SiteRevision: site.Revision, State: "not_placed"}
	// Keep the first placement stable and surface the most urgent replica
	// state. A receipt on a different machine cannot confirm this placement.
	rows, err := tx.QueryContext(ctx, `SELECT p.revision,p.cache_namespace,p.certificate_sha256,p.public_cache_ttl_seconds,p.denied_paths,
 COALESCE(CAST(r.revision AS CHAR),''),r.verified,COALESCE(r.error_code,''),COALESCE(LEAST(r.expires_at,COALESCE(rs.serve_until,r.expires_at))<=UTC_TIMESTAMP(6),FALSE),
 COALESCE(DATE_FORMAT(LEAST(r.expires_at,COALESCE(rs.serve_until,r.expires_at)),'%Y-%m-%dT%H:%i:%s.%fZ'),''),r.cdn_manifest
 FROM cdn_placements p LEFT JOIN assignments a ON a.machine_id=p.machine_id AND a.module=3 AND a.retired_at IS NULL
 LEFT JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 LEFT JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 WHERE p.site_id=UNHEX(?) ORDER BY p.created_at,p.id`, site.ID)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	defer rows.Close()
	priority := map[string]int{"not_placed": 0, "disabled": 1, "verified": 1, "pending": 2, "expired": 3, "failed": 4}
	for rows.Next() {
		item := SiteDeploymentStatus{SiteRevision: site.Revision, State: "pending"}
		var namespace, certificate, pathsRaw, raw []byte
		var ttl uint32
		var verified sql.NullBool
		var expired bool
		var code string
		if err = rows.Scan(&item.PlacementRevision, &namespace, &certificate, &ttl, &pathsRaw, &item.ReleaseRevision, &verified, &code, &expired, &item.ExpiresAt, &raw); err != nil {
			return SiteDeploymentStatus{}, err
		}
		var paths []string
		if json.Unmarshal(pathsRaw, &paths) != nil {
			return SiteDeploymentStatus{}, ErrInvalid
		}
		contains, current, err := containsSite(raw, mustBytes16(site.ID), siteRevision, namespace, certificate, ttl, paths)
		if err != nil {
			return SiteDeploymentStatus{}, err
		}
		switch {
		case code != "" || verified.Valid && !verified.Bool:
			item.State = "failed"
			item.ErrorCode = code
		case expired:
			item.State = "expired"
		case !contains && !site.Enabled && verified.Bool && len(raw) > 0:
			item.State = "disabled"
		case current && site.Enabled && verified.Bool:
			item.State = "verified"
		}
		if priority[item.State] > priority[status.State] ||
			(priority[item.State] == priority[status.State] && item.ExpiresAt < status.ExpiresAt) {
			status = item
		}
	}
	return status, rows.Err()
}
