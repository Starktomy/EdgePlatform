package cdn

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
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

func containsSite(raw []byte, siteID string, revision uint64) (contains, current bool, err error) {
	if len(raw) == 0 {
		return false, false, nil
	}
	want, err := hex.DecodeString(siteID)
	if err != nil || len(want) != 16 {
		return false, false, ErrInvalid
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(raw, &manifest); err != nil {
		return false, false, err
	}
	plan := manifest.GetCdn()
	if plan == nil {
		return false, false, nil
	}
	for _, site := range plan.Sites {
		if bytes.Equal(site.Id, want) {
			return true, site.Revision == revision, nil
		}
	}
	return false, false, nil
}

// SiteDeploymentStatus reconciles a tenant-owned site with the latest complete
// machine release. A verified release for a different site version remains
// pending until the operator publishes the current snapshot.
func (s *Service) SiteDeploymentStatus(ctx context.Context, actor, project, siteID string) (SiteDeploymentStatus, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) {
		return SiteDeploymentStatus{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return SiteDeploymentStatus{}, err
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	if site.ProjectID != project {
		return SiteDeploymentStatus{}, ErrNotFound
	}
	siteRevision, err := strconv.ParseUint(site.Revision, 10, 64)
	if err != nil {
		return SiteDeploymentStatus{}, ErrInvalid
	}
	status := SiteDeploymentStatus{SiteRevision: site.Revision, State: "not_placed"}
	placement, err := loadPlacementTx(ctx, tx, siteID)
	if errors.Is(err, ErrNotFound) {
		return status, nil
	}
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	status.PlacementRevision, status.State = placement.Revision, "pending"

	machine, err := hex.DecodeString(placement.MachineID)
	if err != nil || len(machine) != 16 {
		return SiteDeploymentStatus{}, ErrInvalid
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_releases
 WHERE machine_id=? ORDER BY revision DESC LIMIT 1`, machine).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return status, nil
	}
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	release, err := loadReleaseStatusTx(ctx, tx, machine, revision)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	status.ReleaseRevision = release.Revision
	status.ExpiresAt = release.ExpiresAt

	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT cdn_manifest FROM cdn_releases
 WHERE machine_id=? AND revision=?`, machine, revision).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return status, nil
	}
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	contains, current, err := containsSite(raw, siteID, siteRevision)
	if err != nil {
		return SiteDeploymentStatus{}, err
	}
	switch {
	case !contains && !site.Enabled && release.State == "verified":
		status.State = "disabled"
	case !contains:
		status.State = "pending"
	case release.State == "failed":
		status.State = "failed"
		status.ErrorCode = release.ErrorCode
	case release.State == "expired":
		status.State = "expired"
	case release.State == "verified" && current && site.Enabled:
		status.State = "verified"
	default:
		status.State = "pending"
	}
	return status, nil
}
