package cdn

import (
	"errors"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

func (f *fixture) onlineMachine(name string) string {
	f.t.Helper()
	machine := f.machine(name, "online", `["cdn_https_v1"]`)
	installTestMachineCertificate(f.t, f, machine)
	f.exec(`UPDATE machines SET session_epoch=1 WHERE id=UNHEX(?)`, machine)
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,RANDOM_BYTES(16),1,RANDOM_BYTES(16),cert_digest,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE
 FROM machine_credentials WHERE machine_id=UNHEX(?)`, machine)
	return machine
}

func TestRenewalRequiresCurrentLiveSession(t *testing.T) {
	f := newFixture(t)
	machine := f.onlineMachine("expired-lease")
	site := f.verifiedSite("site", "lost-owner.example", origin(18092))
	f.place("place", site.Site.ID, machine, f.certificate("cert").SHA256, "0")
	result, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "publish", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300, AutoRenew: true})
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active'")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6)")
	var op []byte
	if err = f.db.QueryRowContext(f.ctx, "SELECT operation_id FROM cdn_releases").Scan(&op); err != nil {
		t.Fatal(err)
	}

	// A terminated replica never ran its stream cleanup. The lifecycle
	// still says online when its heartbeat has long since stopped.
	standby := New(f.db, f.resolver)
	for _, tc := range []struct{ breakLease, repair string }{
		{"UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND", "UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE"},
		{"UPDATE machine_sessions SET epoch=2", "UPDATE machine_sessions SET epoch=1"},
		{"UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6)", "UPDATE machine_credentials SET revoked_at=NULL"},
		{"UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6)", "UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 1 HOUR"},
		{"UPDATE machines SET auth_epoch=2", "UPDATE machines SET auth_epoch=1"},
	} {
		f.exec(tc.breakLease)
		if err := standby.renewDueLeases(f.ctx, 1); err != nil {
			t.Fatal(err)
		}
		// Also simulate a candidate that was read before the lease was lost.
		if err := standby.renewLease(f.ctx, op, mustBytes16(machine)); err != nil {
			t.Fatal(err)
		}
		f.count(1, "SELECT COUNT(*) FROM cdn_releases")
		f.exec(tc.repair)
	}
	f.exec("UPDATE machines SET session_epoch=2")
	f.exec("UPDATE machine_sessions SET epoch=2,session_id=RANDOM_BYTES(16),owner_api=RANDOM_BYTES(16)")
	if err := standby.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_releases")
	next, err := standby.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || !next.Pending || next.Revision == result.Revision {
		t.Fatalf("new owner did not renew the release: %+v %v", next, err)
	}
}

func TestVerifiedLeaseRenewalFences(t *testing.T) {
	f := newFixture(t)
	machine := f.onlineMachine("lease-node")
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
	if err != nil || !first.AutoRenew || first.Listen != input.Listen || first.RenewSeconds != input.ExpiresInSeconds {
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
		go func() { ch <- New(f.db, f.resolver).renewDueLeases(f.ctx, 1) }()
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
	machine := f.onlineMachine("shared")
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

func TestRenewalDropsOnlyLegacyPrivateOrigin(t *testing.T) {
	f := newFixture(t)
	machine := f.onlineMachine("legacy-origin")
	for i, name := range []string{"legacy", "public"} {
		site := f.verifiedSite(name, name+".example", origin(uint32(18092+i)))
		f.place("place-"+name, site.Site.ID, machine, f.certificate(name).SHA256, "0")
	}
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "publish", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300, AutoRenew: true}); err != nil {
		t.Fatal(err)
	}
	var data []byte
	if err := f.db.QueryRowContext(f.ctx, "SELECT cdn_manifest FROM cdn_releases WHERE revision=1").Scan(&data); err != nil {
		t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	sites := sitesByHost(manifest.GetCdn())
	sites["legacy.example"].Origins[0].Address = []byte{10, 0, 0, 1}
	raw, err := proto.Marshal(&manifest)
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active'")
	f.exec("UPDATE cdn_releases SET cdn_manifest=?,verified=1,renew_at=UTC_TIMESTAMP(6)", raw)
	if err := f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	next := sitesByHost(f.manifest(machine, 2))
	if len(next) != 1 || !proto.Equal(next["public.example"], sites["public.example"]) {
		t.Fatal("renewed a blocked origin or changed the unaffected site")
	}
}
