package cdn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

func fingerprintFor(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func (f *fixture) certificate(key string) Certificate {
	f.t.Helper()
	certificate, err := f.svc.CreateCertificate(WithRequestID(f.ctx, mustID(f.t)), f.staff, key, CertificateInput{
		SHA256: fingerprintFor(key), Label: "node-" + key,
		NotBefore: time.Now().UTC().Add(-time.Hour), NotAfter: time.Now().UTC().Add(24 * time.Hour),
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return certificate
}

func (f *fixture) machine(name, lifecycle, capabilities string) string {
	f.t.Helper()
	id := mustID(f.t)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),?,'local',?,1,?)`, id, f.org, name, lifecycle, capabilities)
	return id
}

func (f *fixture) verifiedSite(key, domain string, origins []OriginInput) SiteCreated {
	f.t.Helper()
	created, err := f.svc.CreateSite(WithRequestID(f.ctx, mustID(f.t)), f.actor, f.project, key, CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: domain, Origins: origins,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	f.resolver.set("_edge-challenge."+domain, created.Challenge.Value)
	result, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, created.Site.ID, created.Challenge.ClaimID)
	if err != nil || !result.Verified {
		f.t.Fatalf("verify domain: %+v %v", result, err)
	}
	return created
}

func origin(port uint32) []OriginInput {
	return []OriginInput{{Scheme: "http", Host: "93.184.216.2", HostHeader: "origin.test", Port: port, Weight: 1}}
}

func requireRule(t *testing.T, err error, code string) {
	t.Helper()
	var rule *RuleError
	if !errors.As(err, &rule) || rule.Code != code || !errors.Is(err, ErrConflict) {
		t.Fatalf("want rule %q conflict, got %v", code, err)
	}
}

func (f *fixture) place(key, site, machine, certificate, ifMatch string) Placement {
	f.t.Helper()
	placement, err := f.svc.PutPlacement(WithRequestID(f.ctx, mustID(f.t)), f.staff, site, key, ifMatch, PlacementInput{
		MachineID: machine, CertificateSHA256: certificate, PublicCacheTTLSeconds: 120, DeniedPaths: []string{"/private"},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return placement
}

func TestCertificateMetadataAndPlacement(t *testing.T) {
	f := newFixture(t)
	fingerprint := fingerprintFor("cert-one")
	notBefore, notAfter := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond), time.Now().UTC().Add(24*time.Hour).Truncate(time.Microsecond)
	input := CertificateInput{SHA256: fingerprint, Label: "node-cert-one", NotBefore: notBefore, NotAfter: notAfter}
	certificate, err := f.svc.CreateCertificate(f.ctx, f.staff, "cert-one", input)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.SHA256 != fingerprintFor("cert-one") || certificate.Label != "node-cert-one" ||
		certificate.NotAfter == "" || certificate.Hosts == nil || len(certificate.Hosts) != 0 {
		t.Fatalf("certificate = %+v", certificate)
	}
	replay, err := f.svc.CreateCertificate(f.ctx, f.staff, "cert-one", input)
	if err != nil || replay.ID != certificate.ID || replay.SHA256 != certificate.SHA256 {
		t.Fatalf("idempotent certificate: %+v %v", replay, err)
	}
	changedTime, err := f.svc.CreateCertificate(f.ctx, f.staff, "cert-one", CertificateInput{
		SHA256: certificate.SHA256, Label: "node-cert-one", NotBefore: notBefore.Add(time.Second), NotAfter: notAfter,
	})
	if !errors.Is(err, ErrConflict) || changedTime.ID != "" {
		t.Fatalf("different time with same key should conflict: %+v %v", changedTime, err)
	}
	same, err := f.svc.CreateCertificate(f.ctx, f.staff, "cert-two", CertificateInput{
		SHA256: certificate.SHA256, Label: "node-cert-one",
		NotBefore: notBefore, NotAfter: notAfter,
	})
	if !errors.Is(err, ErrConflict) || same.ID != "" {
		t.Fatalf("duplicate fingerprint: %+v %v", same, err)
	}
	f.certificate("unused")
	page, err := f.svc.AdminCertificatesPage(f.ctx, f.staff, "", 10)
	if err != nil || len(page) != 2 {
		t.Fatalf("certificate page: %+v %v", page, err)
	}
	finance, _ := f.addStaff("finance")
	if _, err := f.svc.AdminCertificatesPage(f.ctx, finance, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("finance read certificates: %v", err)
	}

	machine := f.machine("cdn-one", "online", `["cdn_https_v1"]`)
	site := f.verifiedSite("site-one", "deploy.example", origin(18092))
	placement := f.place("placement-one", site.Site.ID, machine, certificate.SHA256, "0")
	if placement.Revision != "1" || placement.MachineID != machine || len(placement.CacheNamespace) != 32 ||
		placement.PublicCacheTTLSeconds != 120 || len(placement.DeniedPaths) != 1 || placement.DeniedPaths[0] != "/private" {
		t.Fatalf("placement = %+v", placement)
	}
	again := f.place("placement-one", site.Site.ID, machine, certificate.SHA256, "0")
	if again.Revision != placement.Revision || again.CacheNamespace != placement.CacheNamespace {
		t.Fatalf("idempotent placement changed: %+v -> %+v", placement, again)
	}
	unchanged := f.place("placement-two", site.Site.ID, machine, certificate.SHA256, "1")
	if unchanged.Revision != "1" || unchanged.CacheNamespace != placement.CacheNamespace {
		t.Fatalf("unchanged placement advanced: %+v", unchanged)
	}
	changed, err := f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "placement-three", "1", PlacementInput{
		MachineID: machine, CertificateSHA256: certificate.SHA256, PublicCacheTTLSeconds: 300,
		DeniedPaths: []string{"/z", "/a", "/a"},
	})
	if err != nil || changed.Revision != "2" || changed.CacheNamespace != placement.CacheNamespace ||
		strings.Join(changed.DeniedPaths, ",") != "/a,/z" {
		t.Fatalf("changed placement: %+v %v", changed, err)
	}
	if _, err := f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "placement-stale", "1", PlacementInput{
		MachineID: machine, CertificateSHA256: certificate.SHA256, PublicCacheTTLSeconds: 301,
	}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale placement: %v", err)
	}
	if _, err := f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "placement-invalid", changed.Revision, PlacementInput{
		MachineID: machine, CertificateSHA256: certificate.SHA256, PublicCacheTTLSeconds: 300,
		DeniedPaths: []string{"/bad path?"},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid denied path: %v", err)
	}

	plain := f.machine("cdn-no-cap", "online", `[]`)
	created := f.machine("cdn-created", "created", `["cdn_https_v1"]`)
	revoked := f.machine("cdn-revoked", "revoked", `["cdn_https_v1"]`)
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "no-cap", changed.Revision, PlacementInput{
		MachineID: plain, CertificateSHA256: certificate.SHA256,
	})
	requireRule(t, err, "cdn_capability_missing")
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "created", changed.Revision, PlacementInput{
		MachineID: created, CertificateSHA256: certificate.SHA256,
	})
	requireRule(t, err, "machine_not_enrolled")
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "revoked", changed.Revision, PlacementInput{
		MachineID: revoked, CertificateSHA256: certificate.SHA256,
	})
	requireRule(t, err, "machine_revoked")
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "missing-cert", changed.Revision, PlacementInput{
		MachineID: machine, CertificateSHA256: fingerprintFor("not-registered"),
	})
	requireRule(t, err, "certificate_not_registered")

	expired := f.certificate("expired")
	f.exec("UPDATE certificates SET not_before=UTC_TIMESTAMP(6)-INTERVAL 2 HOUR, not_after=UTC_TIMESTAMP(6)-INTERVAL 1 HOUR WHERE fingerprint=UNHEX(?)", expired.SHA256)
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site.Site.ID, "expired-cert", changed.Revision, PlacementInput{
		MachineID: machine, CertificateSHA256: expired.SHA256,
	})
	requireRule(t, err, "certificate_expired")
	if _, err := f.svc.GetPlacement(f.ctx, f.actor, site.Site.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("customer read placement: %v", err)
	}
	got, err := f.svc.GetPlacement(f.ctx, f.staff, site.Site.ID)
	if err != nil || got.Revision != "2" || got.CacheNamespace != placement.CacheNamespace {
		t.Fatalf("get placement: %+v %v", got, err)
	}
	certificatePage, err := f.svc.AdminCertificatesPage(f.ctx, f.staff, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, cert := range certificatePage {
		if cert.ID == certificate.ID && (len(cert.Hosts) != 1 || cert.Hosts[0] != "deploy.example") {
			t.Fatalf("certificate hosts = %+v", cert)
		}
	}
	f.count(3, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.placement.put' AND resource_id=UNHEX(?)", site.Site.ID)
	f.count(3, "SELECT COUNT(*) FROM idempotency_keys WHERE action_key='cdn.certificate.create'")
}

func (f *fixture) manifest(machine string, revision uint64) *artifact.CDNPlan {
	f.t.Helper()
	raw := make([]byte, 0)
	if err := f.db.QueryRowContext(f.ctx, `SELECT cdn_manifest FROM cdn_releases
 WHERE machine_id=UNHEX(?) AND revision=?`, machine, revision).Scan(&raw); err != nil {
		f.t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(raw, &manifest); err != nil {
		f.t.Fatal(err)
	}
	if len(manifest.MachineId) != 16 || manifest.Desired == nil || manifest.Desired.Revision != revision || manifest.GetCdn() == nil {
		f.t.Fatalf("bad manifest: %+v", &manifest)
	}
	return manifest.GetCdn()
}

func sitesByHost(plan *artifact.CDNPlan) map[string]*artifact.Site {
	out := make(map[string]*artifact.Site)
	for _, site := range plan.Sites {
		for _, host := range site.VerifiedHosts {
			out[host] = site
		}
	}
	return out
}

func TestPublishReleaseSnapshotsAndStatus(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("release")
	machine := f.machine("cdn-release", "enrolled", `["cdn_https_v1"]`)
	site1 := f.verifiedSite("release-site-1", "one.example", origin(18092))
	placement1 := f.place("release-place-1", site1.Site.ID, machine, certificate.SHA256, "0")

	first, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "release-1", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	})
	if err != nil || first.Revision != "1" || first.AssignmentID == "" || first.State != "pending" ||
		!first.Pending || first.Verified || first.Expired || first.ExpiresAt == "" {
		t.Fatalf("first release: %+v %v", first, err)
	}
	plan := f.manifest(machine, 1)
	if len(plan.Listeners) != 1 || net.IP(plan.Listeners[0].Address).String() != "127.0.0.1" ||
		plan.Listeners[0].Port != 443 || plan.Listeners[0].Transport != artifact.Listener_TCP || len(plan.Sites) != 1 {
		t.Fatalf("manifest listener/sites: %+v", plan)
	}
	site := plan.Sites[0]
	backend := site.GetHttpOrigin()
	if backend == nil || !net.IP(backend.Address).Equal(net.ParseIP("93.184.216.2")) || backend.Port != 18092 ||
		backend.Host != "origin.test" || len(site.CertificateSha256) != sha256.Size || len(site.CacheNamespace) != 16 ||
		site.Revision != 2 || site.GetVerifiedHosts()[0] != "one.example" || site.GetDeniedPaths()[0] != "/private" ||
		site.GetProjectId() == nil || site.GetEntitlementId() == nil {
		t.Fatalf("manifest site: %+v", site)
	}
	if hex.EncodeToString(site.CacheNamespace) != placement1.CacheNamespace {
		t.Fatalf("manifest namespace mismatch: %s vs %s", hex.EncodeToString(site.CacheNamespace), placement1.CacheNamespace)
	}
	replay, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "release-1", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	})
	if err != nil || replay.Revision != "1" || replay.AssignmentID != first.AssignmentID {
		t.Fatalf("release replay: %+v %v", replay, err)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	latest, err := f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || latest.Revision != "1" || latest.State != "pending" {
		t.Fatalf("latest pending: %+v %v", latest, err)
	}
	f.exec(`UPDATE cdn_releases SET verified=1,executed_under_epoch=1,received_at=UTC_TIMESTAMP(6)
 WHERE machine_id=UNHEX(?) AND revision=1`, machine)
	latest, err = f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || latest.State != "verified" || !latest.Verified || latest.Pending {
		t.Fatalf("latest verified: %+v %v", latest, err)
	}
	f.exec(`UPDATE cdn_releases SET verified=0,error_code='invalid_cdn_snapshot'
 WHERE machine_id=UNHEX(?) AND revision=1`, machine)
	latest, err = f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || latest.State != "failed" || latest.ErrorCode != "invalid_cdn_snapshot" {
		t.Fatalf("latest failed: %+v %v", latest, err)
	}
	f.exec(`UPDATE cdn_releases SET verified=1,error_code=NULL,expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND
 WHERE machine_id=UNHEX(?) AND revision=1`, machine)
	latest, err = f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || latest.State != "expired" || !latest.Expired || !latest.Verified {
		t.Fatalf("latest expired: %+v %v", latest, err)
	}

	site2 := f.verifiedSite("release-site-2", "two.example", origin(18093))
	f.place("release-place-2", site2.Site.ID, machine, certificate.SHA256, "0")
	second, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "release-2", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	})
	if err != nil || second.Revision != "2" {
		t.Fatalf("second release: %+v %v", second, err)
	}
	if sites := sitesByHost(f.manifest(machine, 2)); len(sites) != 2 || sites["one.example"] == nil || sites["two.example"] == nil {
		t.Fatalf("second snapshot: %+v", sites)
	}

	disabled := false
	current2, err := f.svc.GetSite(f.ctx, f.actor, f.project, site2.Site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateSite(f.ctx, f.actor, f.project, site2.Site.ID, "disable", current2.Revision, UpdateSiteInput{Enabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	third, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "release-3", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	})
	if err != nil || third.Revision != "3" {
		t.Fatalf("disabled release: %+v %v", third, err)
	}
	if sites := sitesByHost(f.manifest(machine, 3)); len(sites) != 1 || sites["two.example"] != nil {
		t.Fatalf("disabled snapshot: %+v", sites)
	}
	enabled := true
	current2, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site2.Site.ID)
	if _, err := f.svc.UpdateSite(f.ctx, f.actor, f.project, site2.Site.ID, "enable", current2.Revision, UpdateSiteInput{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	fourth, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "release-4", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	})
	if err != nil || fourth.Revision != "4" {
		t.Fatalf("re-enabled release: %+v %v", fourth, err)
	}
	if sites := sitesByHost(f.manifest(machine, 4)); len(sites) != 2 {
		t.Fatalf("re-enabled snapshot: %+v", sites)
	}

	// Multiple fixed origins publish with their weights instead of silently
	// discarding any origin.
	current1, err := f.svc.GetSite(f.ctx, f.actor, f.project, site1.Site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site1.Site.ID, "multi-origin", current1.Revision, []OriginInput{
		{Scheme: "http", Host: "93.184.216.2", HostHeader: "origin.test", Port: 18092, Weight: 1},
		{Scheme: "h3", Host: "93.184.216.2", HostHeader: "origin.test", TLSName: "origin.test", Port: 18093, Weight: 1},
	}); err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "release-multi-unknown", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	requireRule(t, err, "origin_http3_unsupported")
	f.exec(`INSERT INTO machine_worker_health(machine_id,module,reachable,ready,build_id,features,reason_code,last_probe_unix_ms,updated_at)
 VALUES(UNHEX(?),3,TRUE,TRUE,'cdn','["cdn_https_v1"]','',?,UTC_TIMESTAMP(6))
 ON DUPLICATE KEY UPDATE reachable=VALUES(reachable),features=VALUES(features)`, machine, time.Now().UnixMilli())
	_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "release-multi-old", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	requireRule(t, err, "origin_http3_unsupported")
	f.exec(`UPDATE machine_worker_health SET features='["cdn_https_v1","origin_http3"]' WHERE machine_id=UNHEX(?) AND module=3`, machine)
	_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "release-multi", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	f.count(5, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	multi := sitesByHost(f.manifest(machine, 5))
	for _, site := range multi {
		if string(site.Id) == string(mustBytes16(site1.Site.ID)) && (len(site.Origins) != 2 || !site.Origins[0].Http3 || site.Origins[1].Http3) {
			t.Fatalf("multi-origin manifest = %+v", site.Origins)
		}
	}
	current1, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site1.Site.ID)
	if _, err := f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site1.Site.ID, "restore-origin", current1.Revision, origin(18092)); err != nil {
		t.Fatal(err)
	}

	unverified, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "unverified", CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: "unverified.example", Origins: origin(18094),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.place("unverified-place", unverified.Site.ID, machine, certificate.SHA256, "0")
	_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "release-unverified", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	requireRule(t, err, "site_domain_unverified")
	f.exec("DELETE FROM cdn_placements WHERE site_id=UNHEX(?)", unverified.Site.ID)

	emptyMachine := f.machine("cdn-empty", "online", `["cdn_https_v1"]`)
	empty, err := f.svc.PublishRelease(f.ctx, f.staff, emptyMachine, "empty-release", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	if err != nil || empty.Revision != "1" {
		t.Fatalf("empty release: %+v %v", empty, err)
	}
	if plan := f.manifest(emptyMachine, 1); len(plan.Sites) != 0 || len(plan.Listeners) != 1 {
		t.Fatalf("empty plan: %+v", plan)
	}
	f.exec("UPDATE machines SET lifecycle='revoked' WHERE id=UNHEX(?)", emptyMachine)
	_, err = f.svc.PublishRelease(f.ctx, f.staff, emptyMachine, "revoked-release", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	requireRule(t, err, "machine_unavailable")

	if _, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "bad-listen", ReleaseInput{Listen: "0.0.0.0:443", ExpiresInSeconds: 300}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unspecified listen: %v", err)
	}
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "bad-expiry", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 14}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short expiry: %v", err)
	}
}

func TestPublishRejectsOriginShapesAndConcurrentReleases(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("shape")
	machine := f.machine("cdn-shape", "online", `["cdn_https_v1"]`)
	site := f.verifiedSite("no-host-header", "no-header.example", []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092}})
	f.place("shape-place", site.Site.ID, machine, certificate.SHA256, "0")
	_, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "shape-release", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
	requireRule(t, err, "origin_host_header_required")
	f.exec("DELETE FROM cdn_placements WHERE site_id=UNHEX(?)", site.Site.ID)

	hostnameSite := f.verifiedSite("hostname-origin", "hostname.example", origin(18092))
	f.place("hostname-place", hostnameSite.Site.ID, machine, certificate.SHA256, "0")
	// Simulate revisions written by a pre-policy API. Compilation must
	// revalidate the database even when input validation was bypassed.
	for _, host := range []string{"origin.example", "127.0.0.1", "172.16.1.2", "::ffff:10.0.0.1"} {
		f.exec("UPDATE origins SET host=? WHERE version_id=(SELECT config_ref FROM cdn_sites WHERE id=UNHEX(?))", host, hostnameSite.Site.ID)
		_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "hostname-release", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300})
		requireRule(t, err, "origin_address_required")
	}
	f.exec("DELETE FROM cdn_placements WHERE site_id=UNHEX(?)", hostnameSite.Site.ID)

	conflictSite := f.verifiedSite("listener-origin", "listener.example", []OriginInput{{Scheme: "http", Host: "93.184.216.2", HostHeader: "origin.test", Port: 443}})
	f.place("listener-place", conflictSite.Site.ID, machine, certificate.SHA256, "0")
	_, err = f.svc.PublishRelease(f.ctx, f.staff, machine, "listener-release", ReleaseInput{Listen: "93.184.216.2:8443", ExpiresInSeconds: 300})
	requireRule(t, err, "origin_listener_conflict")
	f.exec("DELETE FROM cdn_placements WHERE site_id=UNHEX(?)", conflictSite.Site.ID)

	concurrentSite := f.verifiedSite("concurrent-site", "concurrent-release.example", origin(18092))
	f.place("concurrent-place", concurrentSite.Site.ID, machine, certificate.SHA256, "0")
	const total = 4
	statuses := make([]ReleaseStatus, total)
	errs := make([]error, total)
	var wg sync.WaitGroup
	for i := range total {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := "concurrent-release"
			if i == 1 {
				key = "concurrent-release-other"
			}
			statuses[i], errs[i] = f.svc.PublishRelease(f.ctx, f.staff, machine, key, ReleaseInput{
				Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
			})
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil || statuses[i].Revision == "" {
			t.Fatalf("concurrent release %d: %+v %v", i, statuses[i], err)
		}
	}
	if statuses[0].Revision != statuses[2].Revision || statuses[0].Revision != statuses[3].Revision ||
		statuses[1].Revision == statuses[0].Revision {
		t.Fatalf("concurrent idempotency: %+v", statuses)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=UNHEX(?) AND module=3", machine)
	f.count(1, "SELECT COUNT(*) FROM cdn_releases a JOIN cdn_releases b ON a.machine_id=b.machine_id AND a.revision<b.revision WHERE a.machine_id=UNHEX(?)", machine)
}

func TestPurgeChecksOwnershipBeforePlacement(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("private-site", "private.example", origin(18092))
	purge := func(actor, project, site string, want error) {
		t.Helper()
		if _, err := f.svc.Purge(f.ctx, actor, project, site, "purge-visibility", []string{"/"}); !errors.Is(err, want) {
			t.Fatalf("purge visibility = %v, want %v", err, want)
		}
	}
	purge(f.actor, f.project, strings.Repeat("0", 32), ErrNotFound)
	purge(f.otherActor, f.otherProj, site.Site.ID, ErrNotFound)
	purge(f.actor, f.project, site.Site.ID, ErrConflict)
	machine := f.machine("cdn-private", "enrolled", `["cdn_https_v1"]`)
	f.place("private-placement", site.Site.ID, machine, f.certificate("private-cert").SHA256, "0")
	purge(f.otherActor, f.otherProj, site.Site.ID, ErrNotFound)
	f.count(0, "SELECT COUNT(*) FROM cache_jobs")
}

func TestPurgeRepublishesTargetedRulesForPlacedMachines(t *testing.T) {
	f := newFixture(t)
	certificate := f.certificate("purge-certificate")
	machine := f.machine("cdn-purge", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("purge-site", "purge.example", origin(18092))
	f.place("purge-place", site.Site.ID, machine, certificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "purge-initial", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	job, err := f.svc.Purge(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID, "purge-key",
		[]string{"/assets/*", "/index.html", "/assets/*"})
	if err != nil {
		t.Fatal(err)
	}
	if job.ID == "" || job.State != "running" || job.Generation != "1" || len(job.Paths) != 2 || job.Paths[0] != "/assets/*" {
		t.Fatalf("purge job = %+v", job)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	var manifest []byte
	if err = f.db.QueryRowContext(f.ctx, `SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?)
 ORDER BY revision DESC LIMIT 1`, machine).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	var deployed artifact.Manifest
	if err = proto.Unmarshal(manifest, &deployed); err != nil {
		t.Fatal(err)
	}
	plan := deployed.GetCdn()
	if plan == nil {
		t.Fatal("missing CDN plan")
	}
	if len(plan.Sites) != 1 || len(plan.Sites[0].Purges) != 2 || plan.Sites[0].Purges[0].Generation != 1 ||
		!plan.Sites[0].Purges[0].Prefix || plan.Sites[0].Purges[0].Path != "/assets/" || plan.Sites[0].Purges[1].Prefix {
		t.Fatalf("purge rules = %+v", plan.Sites[0].Purges)
	}
	replay, err := f.svc.Purge(f.ctx, f.actor, f.project, site.Site.ID, "purge-key", []string{"/assets/*", "/index.html"})
	if err != nil || replay.ID != job.ID {
		t.Fatalf("purge replay = %+v, %v", replay, err)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	f.count(1, "SELECT COUNT(DISTINCT expires_at) FROM cdn_releases WHERE machine_id=UNHEX(?)", machine)
	paths := make([]string, 256)
	for i := range paths {
		paths[i] = "/asset" + strconv.Itoa(i)
	}
	if _, err := f.svc.Purge(f.ctx, f.actor, f.project, site.Site.ID, "overflow", paths); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow("SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?) AND revision=3", machine).Scan(&manifest); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(manifest, &deployed); err != nil {
		t.Fatal(err)
	}
	rules := deployed.GetCdn().Sites[0].Purges
	if len(rules) > 256 || !rules[len(rules)-1].Prefix || rules[len(rules)-1].Path != "/" {
		t.Fatal("unbounded or unsafe purge history")
	}
}

func TestWAFPolicyBindingPersistsIntoCDNSnapshot(t *testing.T) {
	f := newFixture(t)
	policy, err := f.svc.CreateWAFPolicy(WithRequestID(f.ctx, mustID(t)), f.staff, "waf-policy",
		"edge baseline", "enforce", []RuleInput{
			{Priority: 20, Kind: "body_size_gt", Expression: "1048576", Action: "block"},
			{Priority: 10, Kind: "path_prefix", Expression: "/private", Action: "block"},
			{Priority: 30, Kind: "client_cidr", Expression: "203.0.113.9/24", Action: "log"},
		})
	if err != nil {
		t.Fatal(err)
	}
	if policy.ID == "" || policy.Mode != "enforce" || len(policy.Rules) != 3 || policy.Rules[0].Priority != 10 ||
		policy.Rules[2].Expression != "203.0.113.0/24" {
		t.Fatalf("policy = %+v", policy)
	}
	if _, err := f.svc.CreateWAFPolicy(f.ctx, f.staff, "bad-waf", "bad", "enforce", []RuleInput{
		{Priority: 1, Kind: "regex", Expression: ".*", Action: "block"},
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsafe regex rule accepted: %v", err)
	}
	certificate := f.certificate("waf-certificate")
	machine := f.machine("cdn-waf", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("waf-site", "waf.example", origin(18092))
	f.place("waf-place", site.Site.ID, machine, certificate.SHA256, "0")
	current, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := f.svc.PutSiteWAF(WithRequestID(f.ctx, mustID(t)), f.actor, f.project, site.Site.ID,
		"bind-waf", current.Revision, policy.ID, "enforce")
	if err != nil || binding.PolicyID != policy.ID || binding.Mode != "enforce" {
		t.Fatalf("binding = %+v, %v", binding, err)
	}
	replay, err := f.svc.PutSiteWAF(f.ctx, f.actor, f.project, site.Site.ID,
		"bind-waf", current.Revision, policy.ID, "enforce")
	if err != nil || replay.Revision != binding.Revision {
		t.Fatalf("binding replay = %+v, %v", replay, err)
	}
	if _, err = f.svc.PutSiteWAF(f.ctx, f.actor, f.project, site.Site.ID,
		"stale-bind", "0", policy.ID, "enforce"); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale WAF binding = %v", err)
	}
	if _, err = f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "waf-release", ReleaseInput{
		Listen: "127.0.0.1:443", ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	var manifestRaw []byte
	if err = f.db.QueryRowContext(f.ctx, `SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?)
 ORDER BY revision DESC LIMIT 1`, machine).Scan(&manifestRaw); err != nil {
		t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err = proto.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	waf := &artifact.WAFPolicy{}
	if len(manifest.GetCdn().Sites) != 1 || proto.Unmarshal(manifest.GetCdn().Sites[0].WafRef, waf) != nil ||
		waf.Mode != "enforce" || len(waf.Rules) != 3 || waf.Rules[0].Kind != artifact.WAFRule_PATH_PREFIX ||
		waf.Rules[2].Kind != artifact.WAFRule_CLIENT_CIDR {
		t.Fatalf("compiled WAF = %+v", waf)
	}
	// A subsequent origin change must copy the binding into its new immutable
	// site version instead of silently dropping protection.
	current, _ = f.svc.GetSite(f.ctx, f.actor, f.project, site.Site.ID)
	if _, err = f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site.Site.ID, "waf-origins", current.Revision, origin(18093)); err != nil {
		t.Fatal(err)
	}
	if err = f.db.QueryRowContext(f.ctx, `SELECT v.id FROM site_versions v JOIN cdn_sites s ON s.config_ref=v.id
 JOIN waf_bindings w ON w.version_id=v.id WHERE s.id=UNHEX(?) AND w.policy_id=UNHEX(?)`, site.Site.ID, policy.ID).Scan(new([]byte)); err != nil {
		t.Fatal(err)
	}
}

func TestReplicateSitePublishesAllRegions(t *testing.T) {
	f := newFixture(t)
	firstCertificate := f.certificate("replica-first-cert")
	secondCertificate := f.certificate("replica-second-cert")
	firstMachine := f.machine("cdn-replica-one", "enrolled", `["cdn_https_v1"]`)
	secondMachine := f.machine("cdn-replica-two", "enrolled", `["cdn_https_v1"]`)
	site := f.verifiedSite("replica-site", "replica.example", origin(18092))
	f.place("replica-primary", site.Site.ID, firstMachine, firstCertificate.SHA256, "0")
	if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, firstMachine, "replica-initial",
		ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	replica, err := f.svc.Replicate(WithRequestID(f.ctx, mustID(t)), f.staff, site.Site.ID, "replica-add", ReplicaInput{
		MachineID: secondMachine, CertificateSHA256: secondCertificate.SHA256,
		Listen: "127.0.0.1:444", PublicCacheTTLSeconds: 90, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300,
	})
	if err != nil || replica.MachineID != secondMachine || replica.State != "pending" || replica.Revision != "1" {
		t.Fatalf("replica = %+v, %v", replica, err)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_placements WHERE site_id=UNHEX(?)", site.Site.ID)
	f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", secondMachine)
	replay, err := f.svc.Replicate(f.ctx, f.staff, site.Site.ID, "replica-add", ReplicaInput{
		MachineID: secondMachine, CertificateSHA256: secondCertificate.SHA256,
		Listen: "127.0.0.1:444", PublicCacheTTLSeconds: 90, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300,
	})
	if err != nil || replay.PlacementID != replica.PlacementID || replay.Revision != replica.Revision {
		t.Fatalf("replica replay = %+v, %v", replay, err)
	}
	statuses, err := f.svc.ListReplicas(f.ctx, f.staff, site.Site.ID)
	if err != nil || len(statuses) != 2 {
		t.Fatalf("replicas = %+v, %v", statuses, err)
	}
	published, err := f.svc.PublishSiteReplicas(WithRequestID(f.ctx, mustID(t)), f.staff, site.Site.ID, "publish-both", 300, true)
	if err != nil || len(published) != 2 || !published[0].AutoRenew || !published[1].AutoRenew {
		t.Fatalf("fanout = %+v, %v", published, err)
	}
	replayed, err := f.svc.PublishSiteReplicas(f.ctx, f.staff, site.Site.ID, "publish-both", 300, true)
	if err != nil || len(replayed) != 2 || replayed[0].Revision != "2" {
		t.Fatalf("fanout replay = %+v %v", replayed, err)
	}
	if _, err = f.svc.PublishSiteReplicas(f.ctx, f.staff, site.Site.ID, "publish-both", 300, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting renewal policy %v", err)
	}
	if _, err = f.svc.PublishSiteReplicas(f.ctx, f.staff, site.Site.ID, "publish-both", 600, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting lifetime %v", err)
	}
	if _, err = f.svc.Replicate(f.ctx, f.staff, site.Site.ID, "replica-add", ReplicaInput{
		MachineID: secondMachine, CertificateSHA256: secondCertificate.SHA256, Listen: "127.0.0.1:444", PublicCacheTTLSeconds: 91, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting replica TTL %v", err)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", firstMachine)
	f.count(2, "SELECT COUNT(*) FROM cdn_releases WHERE machine_id=UNHEX(?)", secondMachine)
	f.exec("UPDATE cdn_releases SET verified=1 WHERE machine_id=UNHEX(?) AND revision=2", firstMachine)
	status, err := f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || status.State != "pending" {
		t.Fatalf("unverified replica hidden: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_releases SET verified=0,error_code='unavailable' WHERE machine_id=UNHEX(?) AND revision=2", secondMachine)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || status.State != "failed" {
		t.Fatalf("failed replica hidden: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_releases SET verified=1,error_code=NULL WHERE machine_id=UNHEX(?) AND revision=2", secondMachine)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || status.State != "verified" {
		t.Fatalf("ready replicas: %+v %v", status, err)
	}
	f.exec("UPDATE cdn_placements SET public_cache_ttl_seconds=25 WHERE machine_id=UNHEX(?)", secondMachine)
	status, err = f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || status.State != "pending" {
		t.Fatalf("stale placement verified: %+v %v", status, err)
	}
}

func TestMachineCacheLimits(t *testing.T) {
	f := newFixture(t)
	primary := f.machine("cache-main", "online", `["cdn_https_v1"]`)
	other := f.machine("cache-other", "online", `["cdn_https_v1"]`)
	publish := func(machine, key string, limits *CacheLimits) (ReleaseStatus, error) {
		return f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, key, ReleaseInput{
			Listen: "127.0.0.1:443", ExpiresInSeconds: 300, CacheLimits: limits,
		})
	}
	for _, l := range []CacheLimits{{4097, 0}, {0, 16385}} {
		if _, err := publish(primary, "cache-invalid", &l); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	want := &CacheLimits{MemoryMiB: 12, DiskMiB: 1024}
	for range 2 {
		first, err := publish(primary, "cache-main", want)
		if err != nil || first.Revision != "1" || first.CacheLimits == nil || *first.CacheLimits != *want {
			t.Fatal(first, err)
		}
	}
	if _, err := publish(primary, "cache-main", &CacheLimits{}); err == nil {
		t.Fatal("accepted different limits under the same idempotency key")
	}
	if _, err := publish(primary, "cache-repeat", nil); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(f.manifest(primary, 2).CacheLimits, want.wire()) {
		t.Fatal("lost machine limits on republish")
	}
	if result, err := publish(other, "cache-other", nil); err != nil || result.CacheLimits != nil {
		t.Fatal(result, err)
	}
	if _, err := publish(primary, "cache-off", &CacheLimits{}); err != nil {
		t.Fatal(err)
	}
	status, err := f.svc.LatestRelease(f.ctx, f.staff, primary)
	if err != nil || status.CacheLimits == nil || *status.CacheLimits != (CacheLimits{}) {
		t.Fatal(status, err)
	}
}
