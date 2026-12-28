package cdn

import (
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func TestVerifiedLeaseRenewalFences(t *testing.T) {
	f := newFixture(t)
	machine := f.machine("lease-node", "online", `["cdn_https_v1"]`)
	site := f.verifiedSite("lease-site", "leases.example", origin(18092))
	f.place("lease-place", site.Site.ID, machine, f.certificate("lease-cert").SHA256, "0")
	input := ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 59, AutoRenew: true}
	publish := func(key string) (ReleaseStatus, error) {
		return f.svc.PublishRelease(f.ctx, f.staff, machine, key, input)
	}
	if _, err := publish("short"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("short lease: %v", err)
	}
	input.ExpiresInSeconds = 300
	first, err := publish("renew")
	if err != nil || !first.AutoRenew {
		t.Fatalf("lease %+v: %v", first, err)
	}
	input.AutoRenew = false
	if _, err = publish("renew"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different policy: %v", err)
	}
	previous := f.manifest(machine, 1)
	f.exec("UPDATE cdn_releases SET renew_at=UTC_TIMESTAMP(6)")
	if err = f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_releases")
	f.exec("UPDATE cdn_releases SET verified=1")
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active'")
	ch := make(chan error, 2)
	for range 2 {
		go func() { ch <- f.svc.renewDueLeases(f.ctx, 1) }()
	}
	for range 2 {
		if err := <-ch; err != nil {
			t.Fatal(err)
		}
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases")
	latest, err := f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || !latest.AutoRenew || !latest.Pending || latest.ExpiresAt <= first.ExpiresAt || !proto.Equal(previous, f.manifest(machine, 2)) {
		t.Fatalf("unexpected successor: %+v %v", latest, err)
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6) WHERE revision=2")
	f.exec("UPDATE cdn_placements SET public_cache_ttl_seconds=12")
	if err = f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	if !proto.Equal(previous, f.manifest(machine, 3)) {
		t.Fatal("renewal deployed a pending placement change")
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6),expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE revision=3")
	if err = f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 90 SECOND WHERE project_id=UNHEX(?)", f.project)
	fixed, err := publish("fixed")
	until, parseErr := time.Parse(time.RFC3339Nano, fixed.ExpiresAt)
	if err != nil || parseErr != nil || fixed.AutoRenew || time.Until(until) > 90*time.Second || time.Until(until) < 80*time.Second {
		t.Fatalf("contract cap: %+v %v %v", fixed, err, parseErr)
	}
	f.exec("UPDATE entitlements SET state='revoked' WHERE id=UNHEX(?)", f.cdnRight)
	_, err = publish("revoked")
	requireRule(t, err, "site_lease_unavailable")
}

func TestLeasesIsolateTenantsOnSharedListener(t *testing.T) {
	f := newFixture(t)
	machine := f.machine("shared", "online", `["cdn_https_v1"]`)
	first := f.verifiedSite("first", "tenant-one.example", origin(18092))
	other := *f
	other.actor, other.project, other.cdnRight = f.otherActor, f.otherProj, f.otherRight
	second := other.verifiedSite("second", "tenant-two.example", origin(18093))
	f.place("place-first", first.Site.ID, machine, f.certificate("first").SHA256, "0")
	f.place("place-second", second.Site.ID, machine, f.certificate("second").SHA256, "0")
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 80 SECOND WHERE project_id=UNHEX(?)", f.project)
	initial, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "shared", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 7200, AutoRenew: true})
	if err != nil {
		t.Fatal(err)
	}
	plan := sitesByHost(f.manifest(machine, 1))
	if len(plan) != 2 || plan["tenant-one.example"].ServeUntilMs >= plan["tenant-two.example"].ServeUntilMs {
		t.Fatal("site-specific expiry lost")
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active'")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6)")
	firstStatus, err := f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, first.Site.ID)
	if err != nil || firstStatus.ExpiresAt >= initial.ExpiresAt {
		t.Fatalf("first tenant limit: %+v %v", firstStatus, err)
	}
	secondStatus, err := f.svc.SiteDeploymentStatus(f.ctx, other.actor, other.project, second.Site.ID)
	if err != nil || secondStatus.ExpiresAt != initial.ExpiresAt {
		t.Fatalf("unrelated contract capped second tenant: %+v %v", secondStatus, err)
	}
	replicas, err := f.svc.ListReplicas(f.ctx, f.staff, first.Site.ID)
	if err != nil || len(replicas) != 1 || replicas[0].ExpiresAt != firstStatus.ExpiresAt {
		t.Fatalf("replica deadline %+v %v", replicas, err)
	}
	// Extending the shorter contract must republish that site even if the
	// machine expiry is still capped by the same longer contract.
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 180 SECOND WHERE project_id=UNHEX(?)", f.project)
	if err = f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	extended := sitesByHost(f.manifest(machine, 2))
	if extended["tenant-one.example"].ServeUntilMs <= plan["tenant-one.example"].ServeUntilMs {
		t.Fatal("shorter contract extension was lost")
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6) WHERE revision=2")
	f.exec("UPDATE entitlements SET state='revoked' WHERE id=UNHEX(?)", f.cdnRight)
	if err = f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	next := sitesByHost(f.manifest(machine, 3))
	if len(next) != 1 || !proto.Equal(next["tenant-two.example"], plan["tenant-two.example"]) {
		t.Fatal("revocation leaked across tenants")
	}
}
