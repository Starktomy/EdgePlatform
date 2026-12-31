package cdn

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestStaffSiteOperations(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	site := f.verifiedSite("admin-site", "admin.example", origin(18092)).Site.ID
	other, err := f.addStaff("proxy")
	if err != nil {
		t.Fatal(err)
	}
	label := "Edge Admin"
	edit := UpdateSiteInput{Label: &label}
	for _, actor := range []string{other, f.actor} {
		op := f.svc.StaffSites(actor)
		if _, err := op.GetSite(ctx, site); !errors.Is(err, ErrDenied) {
			t.Fatalf("details denied: %v", err)
		}
		if _, err := op.UpdateSite(ctx, site, "wrong", "1", edit); !errors.Is(err, ErrDenied) {
			t.Fatalf("edit denied: %v", err)
		}
		if _, err := op.Prefetch(ctx, site, "wrong", []string{"/"}); !errors.Is(err, ErrDenied) {
			t.Fatalf("prefetch denied: %v", err)
		}
		if _, err := f.svc.AdminCacheJobs(ctx, actor, site, "", 20); !errors.Is(err, ErrDenied) {
			t.Fatalf("list denied: %v", err)
		}
	}
	op := f.svc.StaffSites(f.staff)
	current, err := op.GetSite(ctx, site)
	if err != nil || current.ID != site || current.ProjectID != f.project {
		t.Fatal(current, err)
	}
	items, err := f.svc.SearchAdminSites(ctx, f.staff, "ADMIN.EXAMPLE", "configured", "", 10)
	if err != nil || len(items) != 1 || items[0].ID != site {
		t.Fatalf("filter: %+v %v", items, err)
	}
	if _, err := op.UpdateSite(ctx, site, "wildcard", "*", edit); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	rev := items[0].Revision
	first, err := op.UpdateSite(ctx, site, "admin-label", rev, edit)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := op.UpdateSite(ctx, site, "admin-label", rev, edit)
	if err != nil || retry != first {
		t.Fatalf("retry: %+v %v", retry, err)
	}
	if _, err := op.UpdateOrigins(ctx, site, "stale", rev, origin(18093)); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	next, err := op.UpdateOrigins(ctx, site, "admin-origin", strconv.FormatUint(first.Revision, 10), origin(18093))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := f.svc.CreateWAFPolicy(ctx, f.staff, "admin-waf", "admin policy", "observe", []RuleInput{{Priority: 10, Kind: "path_prefix", Expression: "/private", Action: "block"}})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := op.PutSiteWAF(ctx, site, "admin-bind", strconv.FormatUint(next.Revision, 10), policy.ID, "observe")
	if err != nil {
		t.Fatal(err)
	}
	v, err := op.VersionsPage(ctx, site, "", 1)
	if err != nil || len(v) != 2 || v[0].Revision != binding.Revision {
		t.Fatalf("versions: %+v %v", v, err)
	}
	f.count(3, `SELECT COUNT(*) FROM platform_audit WHERE org_id=UNHEX(?) AND resource_id=UNHEX(?) AND principal=?
 AND action IN ('cdn.site.update','cdn.origin.put','cdn.waf.bind')`, f.org, site, f.staff)
	customer, err := f.svc.GetSite(ctx, f.actor, f.project, site)
	if err != nil || customer.Label != label || customer.Origins[0].Port != 18093 {
		t.Fatalf("customer: %+v %v", customer, err)
	}
	status, err := op.DeploymentStatus(ctx, site)
	if err != nil || status.State != "not_placed" {
		t.Fatal(status, err)
	}
	machine := f.machine("admin-cdn", "enrolled", `["cdn_https_v1"]`)
	f.place("admin-place", site, machine, f.certificate("admin-cert").SHA256, "0")
	if _, err := f.svc.PublishRelease(ctx, f.staff, machine, "admin-initial", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	if _, err := op.PublishSite(ctx, site, "admin-release", v[0].Revision, v[0].Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := op.RollbackSite(ctx, site, "admin-stale", v[1].Revision, next.Revision); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	if _, err := op.RollbackSite(ctx, site, "admin-rollback", v[1].Revision, next.Revision+1); err != nil {
		t.Fatal(err)
	}
	purge, err := op.Purge(ctx, site, "admin-purge", []string{"/assets/*", "/assets/*"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := op.Prefetch(ctx, site, "admin-unverified", []string{"/index.html"}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	f.verifyLatestRelease(machine)
	if _, err := op.Prefetch(ctx, site, "admin-prefetch", []string{"/index.html"}); err != nil {
		t.Fatal(err)
	}
	jobs, err := f.svc.AdminCacheJobs(ctx, f.staff, site, "", 1)
	if err != nil || len(jobs) != 2 || jobs[0].Targets != 1 || jobs[0].Completed != 0 || len(jobs[0].Paths) != 1 {
		t.Fatalf("jobs: %+v %v", jobs, err)
	}
	for _, job := range jobs {
		if len(job.Replicas) != 1 || job.Replicas[0].MachineID != machine || job.Replicas[0].Name != "admin-cdn" ||
			job.Replicas[0].Revision == "" || job.Replicas[0].State != "running" {
			t.Fatal(job)
		}
	}
	page, err := f.svc.AdminCacheJobs(ctx, f.staff, site, jobs[0].ID, 1)
	if err != nil || len(page) != 1 || page[0].ID != jobs[1].ID {
		t.Fatalf("page: %+v %v", page, err)
	}
	f.exec("UPDATE jobs SET deadline=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", purge.ID)
	jobs, err = f.svc.AdminCacheJobs(ctx, f.staff, site, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.ID == purge.ID && (job.Failed != 1 || job.State != "failed" || job.Replicas[0].State != "timeout") {
			t.Fatal(job)
		}
	}
	f.exec("DELETE FROM staff_roles WHERE identity_id=UNHEX(?)", f.staff)
	if _, err := op.Purge(ctx, site, "admin-purge", []string{"/assets/*"}); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked: %v", err)
	}
}

func TestStaffDomainOwnership(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	actor, err := f.addStaff("superadmin")
	if err != nil {
		t.Fatal(err)
	}
	op := f.svc.StaffSites(actor)
	grants, err := f.svc.AdminGrants(ctx, actor, f.project, "", 20)
	if err != nil || len(grants) != 1 || grants[0].ID != f.cdnRight {
		t.Fatal(grants, err)
	}
	input := CreateSiteInput{EntitlementID: f.cdnRight, Domain: "staff.example", Origins: origin(18092)}
	if _, err = f.svc.StaffSites(f.actor).CreateSite(ctx, "wrong", input); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	created, err := op.CreateSite(ctx, "staff-created", input)
	if err != nil || created.Site.ProjectID != f.project || created.Challenge == nil || created.Challenge.Value == "" {
		t.Fatal(err)
	}
	replay, err := op.CreateSite(ctx, "staff-created", input)
	if err != nil || replay.Site.ID != created.Site.ID || replay.Challenge != nil {
		t.Fatal(err)
	}
	claim, err := op.AddDomain(ctx, created.Site.ID, "add", "second.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.VerifyDomain(ctx, f.otherActor, f.otherProj, created.Site.ID, claim.ClaimID); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	f.resolver.set(claim.RecordName, "wrong-value")
	pending, err := op.VerifyDomain(ctx, created.Site.ID, claim.ClaimID)
	if err != nil || pending.Verified {
		t.Fatal(pending, err)
	}
	f.resolver.set(claim.RecordName, claim.Value)
	verified, err := op.VerifyDomain(ctx, created.Site.ID, claim.ClaimID)
	if err != nil || !verified.Verified {
		t.Fatal(verified, err)
	}
	f.count(3, "SELECT COUNT(*) FROM platform_audit WHERE org_id=UNHEX(?) AND resource_id=UNHEX(?) AND principal=?", f.org, created.Site.ID, actor)
}

func TestAdminSiteAndCertificatePages(t *testing.T) {
	f := newFixture(t)
	ctx, op := f.ctx, f.svc.StaffSites(f.staff)
	a := f.verifiedSite("a", "shop.example", append(origin(18094), origin(18093)...)).Site.ID
	b := f.verifiedSite("b", "other.example", origin(18092)).Site.ID
	if _, err := op.AddDomain(ctx, a, "pending", "assets.example"); err != nil {
		t.Fatal(err)
	}
	label := strings.Repeat("商", 96)
	if _, err := op.UpdateSite(ctx, a, "label", "2", UpdateSiteInput{Label: &label}); err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE cdn_sites SET config_ref='old' WHERE id=UNHEX(?)", a)
	page, err := f.svc.AdminSitesPage(ctx, f.staff, "", 1)
	if err != nil || len(page) != 2 || page[0].ID >= page[1].ID {
		t.Fatal(page, err)
	}
	for _, item := range page {
		switch item.ID {
		case a:
			if item.Domain != "shop.example" || len(item.Domains) != 2 || len(item.Origins) != 2 ||
				item.Origins[0].Port != 18093 || item.Origins[1].Port != 18094 {
				t.Fatal(item)
			}
		case b:
			if item.Domain != "other.example" || len(item.Domains) != 1 || len(item.Origins) != 1 || item.Origins[0].Port != 18092 {
				t.Fatal(item)
			}
		default:
			t.Fatal(item)
		}
	}
	next, err := f.svc.SitesPage(ctx, f.actor, f.project, page[0].ID, 1)
	if err != nil || len(next) != 1 || next[0].ID != page[1].ID {
		t.Fatal(next, err)
	}
	match, err := f.svc.SearchAdminSites(ctx, f.staff, label, "", "", 10)
	if err != nil || len(match) != 1 || match[0].ID != a {
		t.Fatal(match, err)
	}
	cert, empty := f.certificate("cert"), f.certificate("empty")
	private := f.certificate("private")
	f.exec("UPDATE certificates SET project_id=UNHEX(?) WHERE id=UNHEX(?)", f.project, private.ID)
	machine := f.machine("cdn", "enrolled", `["cdn_https_v1"]`)
	f.place("place-a", a, machine, cert.SHA256, "0")
	f.place("place-b", b, machine, cert.SHA256, "0")
	certs, err := f.svc.AdminCertificatesPage(ctx, f.staff, "", 1)
	if err != nil || len(certs) != 2 || certs[0].ID >= certs[1].ID {
		t.Fatal(certs, err)
	}
	for _, c := range certs {
		switch c.ID {
		case empty.ID:
			if c.Hosts == nil || len(c.Hosts) != 0 {
				t.Fatal(c)
			}
		case cert.ID:
			if !slices.Equal(c.Hosts, []string{"other.example", "shop.example"}) {
				t.Fatal(c)
			}
		default:
			t.Fatal(c)
		}
	}
	tail, err := f.svc.AdminCertificatesPage(ctx, f.staff, certs[0].ID, 1)
	if err != nil || len(tail) != 1 || tail[0].ID != certs[1].ID {
		t.Fatal(tail, err)
	}
}
