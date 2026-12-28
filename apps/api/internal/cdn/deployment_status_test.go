package cdn

import (
	"errors"
	"testing"
)

func TestSiteDeploymentStatus(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("status-site", "status.example", origin(18092))
	siteID := site.Site.ID

	status, err := f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "not_placed" || status.SiteRevision == "" || status.PlacementRevision != "" {
		t.Fatalf("unplaced status: %+v %v", status, err)
	}
	if _, err := f.svc.SiteDeploymentStatus(f.ctx, f.otherActor, f.otherProj, siteID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant status: %v", err)
	}

	certificate := f.certificate("status")
	machine := f.machine("status-node", "online", `["cdn_https_v1"]`)
	placement := f.place("status-place", siteID, machine, certificate.SHA256, "0")
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "pending" || status.PlacementRevision != placement.Revision || status.ReleaseRevision != "" {
		t.Fatalf("placed-only status: %+v %v", status, err)
	}

	publish := func(key string) string {
		t.Helper()
		release, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, key, ReleaseInput{
			Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
		})
		if err != nil {
			t.Fatal(err)
		}
		return release.Revision
	}
	first := publish("status-release-1")
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "pending" || status.ReleaseRevision != first || status.ExpiresAt == "" {
		t.Fatalf("pending release status: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_releases SET verified=1,received_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?) AND revision=?", machine, first)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "verified" || status.ErrorCode != "" {
		t.Fatalf("verified release status: %+v %v", status, err)
	}

	current, err := f.svc.GetSite(f.ctx, f.actor, f.project, siteID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, siteID, "status-change", current.Revision, UpdateSiteInput{Label: stringPtr("changed")}); err != nil {
		t.Fatal(err)
	}
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "pending" || status.ReleaseRevision != first {
		t.Fatalf("stale site revision status: %+v %v", status, err)
	}

	second := publish("status-release-2")
	f.exec("UPDATE cdn_releases SET verified=1 WHERE machine_id=UNHEX(?) AND revision=?", machine, second)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "verified" || status.ReleaseRevision != second {
		t.Fatalf("revised verified status: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_releases SET verified=0,error_code='tls_probe_failed' WHERE machine_id=UNHEX(?) AND revision=?", machine, second)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "failed" || status.ErrorCode != "tls_probe_failed" {
		t.Fatalf("failed release status: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_releases SET verified=1,error_code=NULL,expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE machine_id=UNHEX(?) AND revision=?", machine, second)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "expired" {
		t.Fatalf("expired release status: %+v %v", status, err)
	}

	current, err = f.svc.GetSite(f.ctx, f.actor, f.project, siteID)
	if err != nil {
		t.Fatal(err)
	}
	disabled := false
	if _, err := f.svc.UpdateSite(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, siteID, "status-disable", current.Revision, UpdateSiteInput{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	third := publish("status-release-3")
	f.exec("UPDATE cdn_releases SET verified=1 WHERE machine_id=UNHEX(?) AND revision=?", machine, third)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, siteID)
	if err != nil || status.State != "disabled" || status.ReleaseRevision != third {
		t.Fatalf("disabled site status: %+v %v", status, err)
	}
}

func stringPtr(value string) *string { return &value }

func TestSiteDeploymentStatusRejectsStaffAsCustomer(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("status-staff", "staff-status.example", origin(18092))
	if _, err := f.svc.SiteDeploymentStatus(f.ctx, f.staff, f.project, site.Site.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("staff used customer status: %v", err)
	}
}
