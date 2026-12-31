package cdn

import (
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
)

func (f *fixture) clusterMachine(name, domain string) string {
	f.t.Helper()
	id := f.onlineMachine(name)
	f.exec("UPDATE machines SET fault_domain=? WHERE id=UNHEX(?)", domain, id)
	f.exec(`INSERT INTO machine_worker_health(machine_id,module,reachable,ready,build_id,features,reason_code,last_probe_unix_ms,updated_at)
 VALUES(UNHEX(?),3,TRUE,FALSE,'test','["cdn_https_v1","cdn_multi_listener"]','not_ready',?,UTC_TIMESTAMP(6))`, id, time.Now().UnixMilli())
	return id
}

func (f *fixture) cluster(name string, members ...ClusterMember) Cluster {
	f.t.Helper()
	pool, err := f.svc.CreatePool(f.ctx, f.staff, "create-"+name, name, "region-"+name)
	if err != nil {
		f.t.Fatal(err)
	}
	got, err := f.svc.PutCluster(f.ctx, f.staff, pool.ID, "update-"+name, "0", members)
	if err != nil {
		f.t.Fatal(err)
	}
	return got
}

func cm(id, listen string) ClusterMember {
	return ClusterMember{MachineID: id, Listeners: []string{listen}, Weight: 1, Priority: 1, Enabled: true, SiteLimit: 128}
}

func (f *fixture) acceptDistribution(site string, input DistributionInput) DistributionPlan {
	f.t.Helper()
	plan, err := f.svc.PreviewDistribution(f.ctx, f.staff, site, input)
	if err != nil || len(plan.Blockers) > 0 {
		f.t.Fatalf("%+v %v", plan, err)
	}
	key := mustID(f.t)
	for range 2 {
		d, err := f.svc.ApplyDistribution(f.ctx, f.staff, site, key, plan.Digest, input)
		if err != nil || d.Phase != "queued" {
			f.t.Fatalf("schedule: %+v %v", d, err)
		}
	}
	return plan
}

func (f *fixture) distributionStep(site string) Distribution {
	f.t.Helper()
	f.exec("UPDATE cdn_distributions SET next_check=UTC_TIMESTAMP(6) WHERE site_id=UNHEX(?)", site)
	ok, err := f.svc.nextDistribution(f.ctx)
	if err != nil || !ok {
		f.t.Fatalf("rollout: %v %v", ok, err)
	}
	d, err := f.svc.Distribution(f.ctx, f.staff, site)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *fixture) acknowledgeTarget(d Distribution) {
	f.t.Helper()
	if d.AwaitMachine == "" || d.AwaitRevision == 0 {
		f.t.Fatalf("missing pending release: %+v", d)
	}
	machine := d.AwaitMachine
	f.verifyLatestRelease(machine)
	f.exec(`UPDATE assignments a JOIN cdn_releases r ON a.id=r.assignment_id AND a.desired_rev=r.revision
 SET a.active_rev=r.revision,a.state='active' WHERE a.machine_id=UNHEX(?) AND a.module=3`, machine)
	plan := f.releaseManifest(machine, d.AwaitRevision)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		f.t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	digest := hash[:]
	f.exec(`UPDATE assignments a JOIN machine_worker_health w ON a.machine_id=w.machine_id AND a.module=w.module
 SET a.active_digest=?,w.active_resource_id=a.resource_id,w.active_assignment_id=a.id,w.active_revision=a.active_rev,w.ready=TRUE,
 w.active_digest=?,w.updated_at=UTC_TIMESTAMP(6) WHERE a.machine_id=UNHEX(?) AND a.module=3`, digest, digest, machine)
}

func TestClusterUnionRollingAndDrain(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("store", "store.example", origin(443)).Site.ID
	cert := f.certificate("store-cert")
	a := cm(f.clusterMachine("HK-01", "rack-a"), "192.0.2.1:443")
	b := cm(f.clusterMachine("HK-02", "rack-b"), "192.0.2.2:443")
	c := cm(f.clusterMachine("HK-03", "rack-c"), "192.0.2.3:443")
	first := f.cluster("first", a, b)
	second := f.cluster("second", a, c)
	clusters, err := f.svc.ClustersPage(f.ctx, f.staff, "", 25)
	if err != nil || len(clusters) != 2 || len(clusters[0].Members) != 2 {
		t.Fatalf("clusters: %+v %v", clusters, err)
	}
	input := DistributionInput{Pools: []string{first.ID, second.ID}, CertificateSHA256: cert.SHA256, MinReady: 2, MinDomains: 2}
	plan := f.acceptDistribution(site, input)
	if plan.Replicas != 3 || plan.FaultDomains != 3 {
		t.Fatalf("union: %+v", plan)
	}
	for i := range 3 {
		d := f.distributionStep(site)
		f.count(i+1, "SELECT COUNT(*) FROM cdn_releases")
		next := f.distributionStep(site)
		if next.AwaitMachine != d.AwaitMachine {
			t.Fatalf("advanced without receipt: %+v", next)
		}
		f.acknowledgeTarget(d)
	}
	d := f.distributionStep(site)
	if d.Phase != "active" {
		t.Fatalf("active: %+v", d)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_placements")
	f.count(4, "SELECT COUNT(*) FROM cdn_placement_clusters")
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	if _, err = f.svc.PutCluster(f.ctx, f.staff, first.ID, "drop-A", "1", []ClusterMember{b}); err != nil {
		t.Fatal(err)
	}
	if view, err := f.svc.Distribution(f.ctx, f.staff, site); err != nil || view.Phase != "active" || view.Detail == "" {
		t.Fatalf("missing cluster change: %+v %v", view, err)
	}
	f.acceptDistribution(site, input)
	d = f.distributionStep(site)
	if d.Phase != "active" {
		t.Fatalf("leaving A: %+v", d)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_placements")
	f.count(3, "SELECT COUNT(*) FROM cdn_placement_clusters")
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	if _, err = f.svc.PutCluster(f.ctx, f.staff, second.ID, "drop-B", "1", []ClusterMember{c}); err != nil {
		t.Fatal(err)
	}
	f.acceptDistribution(site, input)
	d = f.distributionStep(site)
	if d.Phase != "draining" {
		t.Fatalf("leaving B: %+v", d)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_placements WHERE drain_since IS NOT NULL")
	old := d.Revision
	if _, err = f.svc.PutCluster(f.ctx, f.staff, second.ID, "restore", "2", []ClusterMember{a, c}); err != nil {
		t.Fatal(err)
	}
	input.MinReady, input.MinDomains = 3, 3
	f.acceptDistribution(site, input)
	if restored := f.distributionStep(site); restored.Phase != "active" {
		t.Fatalf("cancel drain: %+v", restored)
	}
	f.count(0, "SELECT COUNT(*) FROM cdn_placements WHERE drain_since IS NOT NULL")
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	if _, err = f.svc.ConfirmDistributionDrain(f.ctx, f.staff, site, "stale-confirm", old); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale drain confirmation: %v", err)
	}
	if _, err = f.svc.PutCluster(f.ctx, f.staff, second.ID, "remove", "3", []ClusterMember{c}); err != nil {
		t.Fatal(err)
	}
	input.MinReady, input.MinDomains = 2, 2
	f.acceptDistribution(site, input)
	d = f.distributionStep(site)
	if _, err = f.svc.ConfirmDistributionDrain(f.ctx, f.staff, site, "confirm", d.Revision); err != nil {
		t.Fatal(err)
	}
	d = f.distributionStep(site)
	if d.Phase != "withdrawing" {
		t.Fatalf("withdrawal: %+v", d)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_placements")
	f.acknowledgeTarget(d)
	d = f.distributionStep(site)
	if d.Phase != "active" {
		t.Fatalf("final: %+v", d)
	}
	f.count(2, "SELECT COUNT(*) FROM cdn_placements")
	f.count(2, "SELECT COUNT(*) FROM cdn_placement_clusters")
	f.count(4, "SELECT COUNT(*) FROM cdn_releases")
}

func TestClusterFencesAndManualSource(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("store", "store.example", origin(443)).Site.ID
	cert := f.certificate("store-cert")
	primary := liveSteeringMachine(t, f, site, "existing", "192.0.2.1:443", cert)
	m := cm(primary, "192.0.2.1:443")
	pool := f.cluster("first", m)
	if _, err := f.svc.PutCluster(f.ctx, f.staff, pool.ID, "stale", "0", []ClusterMember{m}); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	if _, err := f.svc.PutCluster(f.ctx, f.staff, pool.ID, "duplicate", "1", []ClusterMember{m, m}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	other := cm(f.clusterMachine("other", "other"), "192.0.2.2:443")
	f.exec("UPDATE machines SET org_id=UNHEX(?) WHERE id=UNHEX(?)", f.otherOrg, other.MachineID)
	if _, err := f.svc.PutCluster(f.ctx, f.staff, pool.ID, "foreign", "1", []ClusterMember{m, other}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	input := DistributionInput{Pools: []string{pool.ID}, CertificateSHA256: cert.SHA256, MinReady: 1, MinDomains: 1}
	f.acceptDistribution(site, input)
	got := f.distributionStep(site)
	if got.Phase != "active" || !got.Targets[0].Manual || !slices.Contains(got.Targets[0].Sources, pool.ID) {
		t.Fatalf("%+v", got)
	}
	input.Pools = []string{}
	f.acceptDistribution(site, input)
	got = f.distributionStep(site)
	if got.Phase != "active" || !got.Targets[0].Manual || len(got.Targets[0].Sources) != 0 {
		t.Fatalf("%+v", got)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_releases")
	input.Pools = []string{pool.ID}
	plan, err := f.svc.PreviewDistribution(f.ctx, f.staff, site, input)
	if err != nil {
		t.Fatal(err)
	}
	m.Drain = true
	if _, err = f.svc.PutCluster(f.ctx, f.staff, pool.ID, "drain", "1", []ClusterMember{m}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.ApplyDistribution(f.ctx, f.staff, site, "apply", plan.Digest, input); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale preview accepted: %v", err)
	}
}

func TestClusterApprovalAndAutomaticStandby(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("store", "store.example", origin(443)).Site.ID
	cert := f.certificate("store-cert")
	a := cm(f.clusterMachine("first", "a"), "192.0.2.1:443")
	b := cm(f.clusterMachine("second", "b"), "192.0.2.2:443")
	b.Priority = 2
	pool := f.cluster("pool", a, b)
	input := DistributionInput{Pools: []string{pool.ID}, CertificateSHA256: cert.SHA256, MinReady: 1, MinDomains: 1, AutoFill: true}
	plan := f.acceptDistribution(site, input)
	if plan.Replicas != 1 {
		t.Fatalf("standby was not held: %+v", plan)
	}
	d := f.distributionStep(site)
	f.acknowledgeTarget(d)
	if got := f.distributionStep(site); got.Phase != "active" {
		t.Fatalf("initial: %+v", got)
	}
	f.exec("UPDATE machines SET lifecycle='draining' WHERE id=UNHEX(?)", a.MachineID)
	d = f.distributionStep(site)
	if d.AwaitMachine != b.MachineID {
		t.Fatalf("standby missing: %+v", d)
	}
	f.exec("UPDATE cdn_releases SET verified=FALSE,error_code='test-failure' WHERE machine_id=UNHEX(?)", b.MachineID)
	if got := f.distributionStep(site); got.Phase != "failed" {
		t.Fatalf("failed receipt ignored: %+v", got)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_placements WHERE machine_id=UNHEX(?) AND drain_since IS NULL", a.MachineID)
}

func TestClusterStandbyBoundaries(t *testing.T) {
	slot := DistributionTarget{MachineID: "a", Domain: "region-1", Action: "skip", Sources: []string{"pool"}, Listeners: []string{"192.0.2.1:443"}}
	a := clusterApproval{Input: DistributionInput{AutoFill: true}, DistributionPlan: DistributionPlan{Targets: []DistributionTarget{slot}}}
	next := slot
	next.Action = "add"
	if !a.canPublish(next) {
		t.Fatal("approved standby refused")
	}
	for _, alter := range []func(*DistributionTarget){
		func(t *DistributionTarget) { t.Listeners = []string{"192.0.2.2:443"} },
		func(t *DistributionTarget) { t.Sources = nil },
		func(t *DistributionTarget) { t.Sources = []string{"other"} },
		func(t *DistributionTarget) { t.Domain = "region-2" },
		func(t *DistributionTarget) { t.MachineID = "b" },
		func(t *DistributionTarget) { t.Action = "retry" },
	} {
		changed := next
		alter(&changed)
		if a.canPublish(changed) {
			t.Fatalf("stale standby accepted: %+v", changed)
		}
	}
	a.Targets[0].Sources = nil
	if a.canPublish(next) {
		t.Fatal("capacity-blocked machine admitted after approval")
	}
}
