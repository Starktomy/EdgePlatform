package cdn

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

type steeringProvider struct {
	mu           sync.Mutex
	records      map[string][]string
	replaceCalls int
	fail         bool
	delay        time.Duration
}

func (p *steeringProvider) Lookup(context.Context, string) ([]storedDNSRecord, error) {
	return nil, nil
}

func (p *steeringProvider) Replace(_ context.Context, _ string, kind string, values []string, _ uint32) error {
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.replaceCalls++
	if p.fail {
		return errors.New("provider unavailable")
	}
	if p.records == nil {
		p.records = make(map[string][]string)
	}
	p.records[kind] = append([]string(nil), values...)
	return nil
}

func (p *steeringProvider) ChallengeTXT(context.Context, string, string, uint32, bool) error {
	return nil
}

func (p *steeringProvider) snapshot() (map[string][]string, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	result := make(map[string][]string, len(p.records))
	for kind, values := range p.records {
		result[kind] = append([]string(nil), values...)
	}
	return result, p.replaceCalls
}

func steeringConnection(t *testing.T, f *fixture, zone string) DNSConnection {
	t.Helper()
	if f.svc.secret == nil {
		f.svc.secret = []byte("01234567890123456789012345678901")
	}
	connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "steering-dns-"+zone, DNSConnectionInput{
		Zone: zone, Provider: "rfc2136",
		Credentials: json.RawMessage(`{"server":"93.184.216.2:53","key_name":"edge","key_secret":"dGVzdC1zZWNyZXQ=","algorithm":"hmac-sha256"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return connection
}

func liveSteeringMachine(t *testing.T, f *fixture, site, name, listen string, certificate Certificate) string {
	t.Helper()
	machine := f.machine(name, "online", `["cdn_https_v1"]`)
	var placements int
	if err := f.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM cdn_placements WHERE site_id=UNHEX(?)`, site).Scan(&placements); err != nil {
		t.Fatal(err)
	}
	if placements == 0 {
		f.place(name+"-place", site, machine, certificate.SHA256, "0")
		if _, err := f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, name+"-release", ReleaseInput{
			Listen: listen, ExpiresInSeconds: 600,
		}); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := f.svc.Replicate(WithRequestID(f.ctx, mustID(t)), f.staff, site, name+"-replica", ReplicaInput{
			MachineID: machine, CertificateSHA256: certificate.SHA256, Listen: listen,
			PublicCacheTTLSeconds: 120, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 600,
		}); err != nil {
			t.Fatal(err)
		}
	}
	f.verifyLatestRelease(machine)
	revision := f.latestReleaseRevision(machine)
	f.exec(`UPDATE assignments SET active_rev=?,desired_rev=?,state='active' WHERE machine_id=UNHEX(?) AND module=3`, revision, revision, machine)
	f.exec(`UPDATE machines SET session_epoch=1 WHERE id=UNHEX(?)`, machine)
	certDigest := sha256.Sum256([]byte("steering-cert-" + machine))
	keyDigest := sha256.Sum256([]byte("steering-key-" + machine))
	requestID := make([]byte, 16)
	copy(requestID, certDigest[:16])
	requestDigest := sha256.Sum256([]byte("steering-request-" + machine))
	f.exec(`INSERT INTO machine_credentials
 (cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,parent_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,X'01',?,?,NULL,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`,
		certDigest[:], machine, keyDigest[:], requestID, requestDigest[:])
	sessionID := make([]byte, 16)
	copy(sessionID, keyDigest[:16])
	owner := make([]byte, 16)
	copy(owner, requestDigest[:16])
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 VALUES(UNHEX(?),?,1,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE)`, machine, sessionID, owner, certDigest[:])
	var assignment, resource string
	if err := f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(resource_id)) FROM assignments
 WHERE machine_id=UNHEX(?) AND module=3 AND retired_at IS NULL`, machine).Scan(&assignment, &resource); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	var manifest artifact.Manifest
	if err := f.db.QueryRowContext(f.ctx, "SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?) AND revision=?", machine, revision).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	digest := manifest.GetDesired().GetContentSha256()
	f.exec("UPDATE assignments SET active_digest=? WHERE id=UNHEX(?)", digest, assignment)
	f.exec(`INSERT INTO machine_worker_health
 (machine_id,module,reachable,ready,build_id,features,active_resource_id,active_assignment_id,active_revision,active_digest,reason_code,last_probe_unix_ms,updated_at)
 VALUES(UNHEX(?),3,1,1,'steering-test','[]',UNHEX(?),UNHEX(?),?,?, '', ?,UTC_TIMESTAMP(6))
 ON DUPLICATE KEY UPDATE reachable=1,ready=1,active_resource_id=VALUES(active_resource_id),
 active_assignment_id=VALUES(active_assignment_id),active_revision=VALUES(active_revision),active_digest=VALUES(active_digest),
 reason_code='',last_probe_unix_ms=VALUES(last_probe_unix_ms),updated_at=UTC_TIMESTAMP(6)`,
		machine, resource, assignment, revision, digest[:],
		time.Now().UnixMilli())
	return machine
}

func steeringFixture(t *testing.T) (*fixture, *steeringProvider, SiteCreated, DNSConnection) {
	t.Helper()
	f := newFixture(t)
	provider := &steeringProvider{}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
	site := f.verifiedSite("steering-site", "steer.example", origin(18092))
	connection := steeringConnection(t, f, "steer.example")
	return f, provider, site, connection
}

func TestSteeringUsesOnlyVerifiedLiveDualStackReplicas(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	certificate := f.certificate("steering-cert")
	primary := liveSteeringMachine(t, f, site.Site.ID, "steering-v4", "192.0.2.10:443", certificate)
	secondary := liveSteeringMachine(t, f, site.Site.ID, "steering-v6", "[2001:db8::10]:443", certificate)

	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-config", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	claim, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	if err != nil || claim.State != "active" || len(claim.Desired) != 2 {
		t.Fatalf("reconciled steering = %+v, %v", claim, err)
	}
	records, calls := provider.snapshot()
	if !slicesEqual(records["A"], []string{"192.0.2.10"}) || !slicesEqual(records["AAAA"], []string{"2001:db8::10"}) || calls != 2 {
		t.Fatalf("DNS records=%v calls=%d", records, calls)
	}
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.steering.apply'")
	if _, err = f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID); err != nil {
		t.Fatal(err)
	}
	if _, calls = provider.snapshot(); calls != 2 {
		t.Fatalf("unchanged steering wrote DNS again: %d", calls)
	}
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.steering.apply'")
	f.exec(`UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE machine_id=UNHEX(?)`, primary)
	claim, err = f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	if err != nil || claim.State != "active" {
		t.Fatalf("IPv4 failover reconciliation = %+v, %v", claim, err)
	}
	records, calls = provider.snapshot()
	if len(records["A"]) != 0 || !slicesEqual(records["AAAA"], []string{"2001:db8::10"}) || calls != 4 {
		t.Fatalf("IPv4 was not withdrawn: %v calls=%d", records, calls)
	}
	f.exec(`UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE machine_id=UNHEX(?)`, secondary)
	claim, err = f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	if err != nil || claim.State != "degraded" || len(claim.Desired) != 0 {
		t.Fatalf("empty steering = %+v, %v", claim, err)
	}
	records, _ = provider.snapshot()
	if len(records["A"]) != 0 || len(records["AAAA"]) != 0 {
		t.Fatalf("stale DNS endpoints remain: %v", records)
	}
}

func TestSteeringRetainsFailureAndRetriesProvider(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	certificate := f.certificate("steering-failure-cert")
	liveSteeringMachine(t, f, site.Site.ID, "steering-failure", "192.0.2.20:443", certificate)
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-failure-config", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	provider.fail = true
	if _, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID); !errors.Is(err, ErrConflict) {
		t.Fatalf("provider failure = %v", err)
	}
	view, err := f.svc.Steering(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || len(view.Claims) != 1 || view.Claims[0].State != "failed" || view.Claims[0].ErrorCode != "dns_update_failed" {
		t.Fatalf("failed steering view = %+v, %v", view, err)
	}
	provider.fail = false
	claim, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	if err != nil || claim.State != "active" {
		t.Fatalf("retry steering = %+v, %v", claim, err)
	}
}

func TestSteeringRejectsCrossTenantAndOutOfZoneConfiguration(t *testing.T) {
	f, _, site, connection := steeringFixture(t)
	badSite := f.verifiedSite("steering-other-zone", "outside.example", origin(18093))
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, badSite.Site.ID, badSite.Challenge.ClaimID,
		"steering-outside", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err == nil {
		t.Fatal("out-of-zone steering connection accepted")
	}
	if _, err := f.svc.ConfigureSteering(f.ctx, f.otherActor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-other-tenant", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant configure = %v", err)
	}
	if _, err := f.svc.Steering(f.ctx, f.otherActor, f.project, site.Site.ID); !errors.Is(err, ErrDenied) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant view = %v", err)
	}
}

func TestSteeringWorkersSerializeAndSkipDuplicateUpdates(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	provider.delay = 100 * time.Millisecond
	certificate := f.certificate("steering-worker-cert")
	liveSteeringMachine(t, f, site.Site.ID, "steering-worker", "192.0.2.30:443", certificate)
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-workers", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errorsOut := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errorsOut <- f.svc.reconcileSteeringDue(f.ctx, 10)
		}()
	}
	wg.Wait()
	close(errorsOut)
	for err := range errorsOut {
		if err != nil && !errors.Is(err, ErrConflict) {
			t.Fatalf("worker error = %v", err)
		}
	}
	_, calls := provider.snapshot()
	if calls != 2 {
		t.Fatalf("concurrent workers applied %d record writes, want A and AAAA once", calls)
	}
}

func slicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func TestDisablingSteeringClearsDriftAndRetainsReplay(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	certificate := f.certificate("steering-disable-cert")
	liveSteeringMachine(t, f, site.Site.ID, "steering-disable", "192.0.2.40:443", certificate)
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-disable-config", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.DisableSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, "steering-disable"); err != nil {
		t.Fatal(err)
	}
	records, _ := provider.snapshot()
	if len(records["A"]) != 0 || len(records["AAAA"]) != 0 {
		t.Fatalf("disabled steering left DNS records: %v", records)
	}
	f.count(0, "SELECT COUNT(*) FROM cdn_steering_policies")
	if _, err := f.svc.DisableSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, "steering-disable"); err != nil {
		t.Fatalf("disable replay: %v", err)
	}
}

func TestSteeringWithdrawsWhenCDNWorkerStopsReportingReady(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	certificate := f.certificate("steering-health-cert")
	machine := liveSteeringMachine(t, f, site.Site.ID, "steering-health", "192.0.2.50:443", certificate)
	if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
		"steering-health-config", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	if claim, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID); err != nil || claim.State != "active" {
		t.Fatalf("healthy steering = %+v, %v", claim, err)
	}
	f.exec("UPDATE machine_worker_health SET ready=0 WHERE machine_id=UNHEX(?) AND module=3", machine)
	claim, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	if err != nil || claim.State != "degraded" || len(claim.Desired) != 0 {
		t.Fatalf("unready worker steering = %+v, %v", claim, err)
	}
	records, _ := provider.snapshot()
	if len(records["A"]) != 0 || len(records["AAAA"]) != 0 {
		t.Fatalf("unready worker remained in DNS: %v", records)
	}
}

func TestSteeringRequiresPublishedHostAndCurrentEntitlement(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	machine := liveSteeringMachine(t, f, site.Site.ID, "host-check", "192.0.2.60:443", f.certificate("host-cert"))
	other, err := f.svc.AddDomain(f.ctx, f.actor, f.project, site.Site.ID, "new-host", "extra.steer.example")
	if err != nil {
		t.Fatal(err)
	}
	f.resolver.set("_edge-challenge.extra.steer.example", other.Value)
	if verified, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, site.Site.ID, other.ClaimID); err != nil || !verified.Verified {
		t.Fatalf("verify=%+v err=%v", verified, err)
	}
	configure := func(claim string) {
		t.Helper()
		if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, "configure-"+claim, SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	configure(other.ClaimID)
	configure(site.Challenge.ClaimID)
	view, err := f.svc.Steering(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || len(view.Claims) != 2 {
		t.Fatalf("steering view: %+v err=%v", view, err)
	}
	for _, c := range view.Claims {
		if c.Connection != connection.ID || (len(c.Desired) > 0) != (c.ClaimID == site.Challenge.ClaimID) {
			t.Fatalf("incorrect claim: %+v", c)
		}
	}
	check := func(id, state string) {
		t.Helper()
		c, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, id)
		if err != nil || c.State != state {
			t.Fatalf("claim=%+v err=%v", c, err)
		}
	}
	check(other.ClaimID, "degraded")
	check(site.Challenge.ClaimID, "active")
	f.exec("UPDATE machine_worker_health SET active_digest=RANDOM_BYTES(32) WHERE machine_id=UNHEX(?)", machine)
	check(site.Challenge.ClaimID, "degraded")
	f.exec("UPDATE machine_worker_health w JOIN assignments a ON a.id=w.active_assignment_id SET w.active_digest=a.active_digest")
	check(site.Challenge.ClaimID, "active")
	f.exec("UPDATE entitlements SET state='revoked' WHERE id=UNHEX(?)", f.cdnRight)
	check(site.Challenge.ClaimID, "degraded")
	records, _ := provider.snapshot()
	if len(records["A"])+len(records["AAAA"]) != 0 {
		t.Fatalf("revoked site retained DNS: %v", records)
	}
}

func TestSteeringDisableRecoversAfterOutage(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	liveSteeringMachine(t, f, site.Site.ID, "steering-retry", "192.0.2.41:443", f.certificate("retry-cert"))
	configure := func(key string) {
		t.Helper()
		if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID,
			key, SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
		if err := f.svc.reconcileSteeringDue(f.ctx, 2); err != nil {
			t.Fatal(err)
		}
	}
	disable := func() error {
		_, err := f.svc.DisableSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, "disable-retry")
		return err
	}
	configure("start")
	provider.fail = true
	if err := disable(); err == nil {
		t.Fatal("provider outage acknowledged as complete")
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_steering_policies WHERE deleting AND state='failed'")
	provider.fail = false
	f.exec("UPDATE dns_connections SET state='disabled'")
	_, calls := provider.snapshot()
	if err := f.svc.reconcileSteeringDue(f.ctx, 2); err == nil {
		t.Fatal("disabled connection was used")
	}
	if _, updated := provider.snapshot(); updated != calls {
		t.Fatal("DNS changed through a disabled connection")
	}
	f.exec("UPDATE dns_connections SET state='valid'")
	if err := f.svc.reconcileSteeringDue(f.ctx, 2); err != nil {
		t.Fatal(err)
	}
	f.count(0, "SELECT COUNT(*) FROM cdn_steering_policies")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.steering.removed'")
	if records, _ := provider.snapshot(); len(records["A"])+len(records["AAAA"]) != 0 {
		t.Fatal("records still present")
	}
	configure("restart")
	if err := disable(); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_steering_policies WHERE NOT deleting AND state='active'")
}

func TestManualAddressChangesExcludeAutomaticSteering(t *testing.T) {
	f, provider, site, connection := steeringFixture(t)
	claim := site.Challenge.ClaimID
	configure := func() error {
		_, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, site.Site.ID, claim, "configure-exclusion", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60})
		return err
	}
	f.exec(`INSERT INTO dns_changes(id,connection_id,claim_id,request_key,request_digest,record_name,record_type,ttl,before_value,after_value,state,lease_until)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'test',REPEAT('a',32),'steer.example','A',60,'[]','[]','pending',UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE)`, mustID(t), connection.ID, claim)
	if err := configure(); !errors.Is(err, ErrConflict) {
		t.Fatalf("started steering during manual change: %v", err)
	}
	f.exec("UPDATE dns_changes SET state='applied',lease_until=NULL WHERE claim_id=UNHEX(?)", claim)
	if err := configure(); err != nil {
		t.Fatal(err)
	}
	for kind, value := range map[string]string{"A": "192.0.2.1", "AAAA": "2001:db8::1", "CNAME": "other.steer.example"} {
		_, err := f.svc.ApplyDNSRecord(f.ctx, f.actor, f.project, connection.ID, "manual-exclusion-"+kind, DNSRecordInput{ClaimID: claim, Type: kind, Values: []string{value}, TTL: 60})
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("manual %s write during steering: %v", kind, err)
		}
	}
	if _, calls := provider.snapshot(); calls != 0 {
		t.Fatal("provider changed")
	}
}

func TestSteeringIgnoresUnsafeReleaseBeforeAgentReconnect(t *testing.T) {
	f, _, site, _ := steeringFixture(t)
	machine := liveSteeringMachine(t, f, site.Site.ID, "legacy-steering", "192.0.2.51:443", f.certificate("legacy-cert"))
	check := func(want int) {
		t.Helper()
		ready, err := readySteeringEndpoints(f.ctx, f.db, site.Site.ID)
		if err != nil || len(ready.byHost) != want {
			t.Fatalf("ready host count = %d, want %d: %v", len(ready.byHost), want, err)
		}
	}
	check(1)
	var data []byte
	if err := f.db.QueryRowContext(f.ctx, "SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?)", machine).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.GetCdn().Sites[0].Origins[0].Address = []byte{10, 0, 0, 1}
	raw, err := proto.Marshal(&manifest)
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE cdn_releases SET cdn_manifest=? WHERE machine_id=UNHEX(?)", raw, machine)
	check(0)
	f.exec("UPDATE cdn_releases SET error_code='cdn_origin_blocked' WHERE machine_id=UNHEX(?)", machine)
	release, err := f.svc.LatestRelease(f.ctx, f.staff, machine)
	if err != nil || release.Verified || release.Pending || release.State != "failed" || release.ErrorCode != "cdn_origin_blocked" {
		t.Fatalf("blocked machine release = %+v, %v", release, err)
	}
	view, err := f.svc.SiteDeploymentStatus(f.ctx, f.actor, f.project, site.Site.ID)
	if err != nil || view.State != "failed" || view.ErrorCode != "cdn_origin_blocked" {
		t.Fatalf("blocked site deployment = %+v, %v", view, err)
	}
}

type heldDNS struct {
	*steeringProvider
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *heldDNS) Replace(ctx context.Context, domain, kind string, values []string, ttl uint32) error {
	if domain == "steer.example" {
		p.once.Do(func() { close(p.started) })
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.release:
		}
	}
	return p.steeringProvider.Replace(ctx, domain, kind, values, ttl)
}

func TestSteeringDoesNotPinConnectionOrBlockAnotherDomain(t *testing.T) {
	f, base, site, connection := steeringFixture(t)
	other := f.verifiedSite("second-site", "other.steer.example", origin(18093))
	for i, s := range []SiteCreated{site, other} {
		if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, s.Site.ID, s.Challenge.ClaimID, []string{"first-dns", "second-dns"}[i], SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	p := &heldDNS{steeringProvider: base, started: make(chan struct{}), release: make(chan struct{})}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return p, nil }
	f.db.SetMaxOpenConns(1)
	done := make(chan error, 1)
	go func() {
		_, err := f.svc.ReconcileSteering(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
		done <- err
	}()
	select {
	case <-p.started:
	case <-time.After(3 * time.Second):
		close(p.release)
		t.Fatal("provider did not start")
	}
	ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	_, err := f.svc.ReconcileSteering(ctx, f.actor, f.project, other.Site.ID, other.Challenge.ClaimID)
	_, conflict := f.svc.ReconcileSteering(ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID)
	_, updated := f.svc.ConfigureSteering(ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, "first-edited", SteeringConfig{ConnectionID: connection.ID, TTLSeconds: 90})
	close(p.release)
	if late := <-done; err != nil || !errors.Is(conflict, ErrConflict) || updated != nil || !errors.Is(late, ErrConflict) {
		t.Fatalf("other %v busy %v update %v late %v", err, conflict, updated, late)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_steering_policies WHERE state='pending' AND ttl_seconds=90 AND lease_id IS NULL")
}

// Single-pass driver for tests that inspect the result of each database job.
func (s *Service) reconcileSteeringDue(ctx context.Context, limit int) error {
	batches, err := s.steeringBatchesDue(ctx, limit)
	for _, claims := range batches {
		err = errors.Join(err, s.reconcileSteeringBatch(ctx, claims, time.Minute))
	}
	return err
}

func TestSteeringBacklogAndBlockedProviderDoNotDelayOtherProviders(t *testing.T) {
	f, base, site, connection := steeringFixture(t)
	other, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "other-provider", DNSConnectionInput{
		Zone: "steer.example", Provider: "bunny", Credentials: json.RawMessage(`{"token":"test-key"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	configure := func(s SiteCreated, key, id string) {
		t.Helper()
		if _, err := f.svc.ConfigureSteering(f.ctx, f.actor, f.project, s.Site.ID, s.Challenge.ClaimID, key,
			SteeringConfig{ConnectionID: id, TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	configure(site, "steering-held", connection.ID)
	configure(f.verifiedSite("second-site", "second.steer.example", origin(18093)), "steering-second", connection.ID)
	configure(f.verifiedSite("third-site", "third.steer.example", origin(18094)), "steering-third", connection.ID)
	fast := f.verifiedSite("fast-site", "fast.steer.example", origin(18095))
	configure(fast, "steering-fast", other.ID)
	// Keep the second connection behind the unchecked backlog by age,
	// but make it due so the limit must interleave the two connections.
	f.exec("UPDATE cdn_steering_policies SET checked_at=UTC_TIMESTAMP(6)-INTERVAL 15 SECOND WHERE connection_id=UNHEX(?)", other.ID)
	batches, err := f.svc.steeringBatchesDue(f.ctx, 2)
	if err != nil || len(batches) != 2 || len(batches["rfc2136:"+connection.ID]) != 1 ||
		!slicesEqual(batches["bunny:"+other.ID], []string{fast.Challenge.ClaimID}) {
		t.Fatalf("unbalanced provider selection: %v, %v", batches, err)
	}

	// Make the second provider eligible only after the first tick.
	f.exec("UPDATE cdn_steering_policies SET lease_until=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE WHERE connection_id=UNHEX(?)", other.ID)
	if batches, err := f.svc.steeringBatchesDue(f.ctx, maxSteeringBatch); err != nil ||
		len(batches) != 1 || len(batches["rfc2136:"+connection.ID]) != 3 {
		t.Fatalf("leased connection entered the queue: %v, %v", batches, err)
	}
	held := &heldDNS{steeringProvider: base, started: make(chan struct{}), release: make(chan struct{})}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return held, nil }
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.svc.RunSteering(ctx, time.Second)
	}()
	defer func() { cancel(); close(held.release); <-done }()
	select {
	case <-held.started:
	case <-time.After(3 * time.Second):
		t.Fatal("first provider did not start")
	}
	f.exec("UPDATE cdn_steering_policies SET lease_until=NULL WHERE connection_id=UNHEX(?)", other.ID)
	until := time.Now().Add(4 * time.Second)
	for time.Now().Before(until) {
		var n int
		if err := f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM cdn_steering_policies WHERE applied_at IS NOT NULL").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 3 {
			f.count(1, "SELECT COUNT(*) FROM cdn_steering_policies WHERE connection_id=UNHEX(?) AND applied_at IS NOT NULL", other.ID)
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("provider backlog or an earlier tick blocked DNS reconciliation")
}
