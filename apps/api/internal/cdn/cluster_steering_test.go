package cdn

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestClusterAnycastRequiresEveryOriginAndEveryHostname(t *testing.T) {
	out := steeringEndpoints{byHost: map[string][]string{}, byRegion: map[string]map[string][]string{}, hold: map[string]bool{}, managed: map[string]map[string][][32]byte{}}
	addr := netip.MustParseAddr("192.0.2.1")
	first := ingressReceipt{machine: "a", port: 443, hosts: []string{"shop.example", "only-a.example"}, regions: []string{"HK"}}
	second := ingressReceipt{machine: "b", port: 443, hosts: []string{"shop.example"}, regions: []string{"HK"}}
	out.addIngress(addr, []string{"a", "b"}, []ingressReceipt{first})
	if len(out.byHost) != 0 || !heldFamilies("shop.example", out)["A"] {
		t.Fatal("single receipt exposed shared VIP")
	}
	out.addIngress(addr, []string{"a", "b"}, []ingressReceipt{second, first})
	if !slices.Equal(out.byHost["shop.example"], []string{addr.String()}) || len(out.byHost["only-a.example"]) != 0 ||
		len(out.managed["shop.example"][addr.String()]) != 2 || !heldFamilies("only-a.example", out)["A"] {
		t.Fatalf("unexpected coverage: %+v", out)
	}
	records := withoutHeld([]SteeringRecord{{Type: "A"}, {Type: "AAAA", Values: []string{"2001:db8::2"}}}, heldFamilies("only-a.example", out))
	if len(records) != 1 || records[0].Type != "AAAA" {
		t.Fatal("one missing family broke an independent fallback")
	}
}

func TestClusterDualStackAndGeoRegions(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("site", "dual.example", origin(443)).Site.ID
	cert := f.certificate("dual-cert")
	id := f.clusterMachine("dual", "rack-7")
	m := cm(id, "192.0.2.1:443")
	m.Listeners = append(m.Listeners, "[2001:db8::1]:443")
	first := f.cluster("first", m)
	second := f.cluster("second", m)
	in := DistributionInput{Pools: []string{first.ID, second.ID}, CertificateSHA256: cert.SHA256, MinReady: 1, MinDomains: 1}
	f.acceptDistribution(site, in)
	d := f.distributionStep(site)
	if d.Phase != "publishing" {
		t.Fatalf("publish: %+v", d)
	}
	f.acknowledgeTarget(d)
	if d = f.distributionStep(site); d.Phase != "active" {
		t.Fatalf("active: %+v", d)
	}
	got, err := readySteeringEndpoints(f.ctx, f.db, site)
	if err != nil || !slices.Equal(got.regions, []string{"region-first", "region-second"}) ||
		!slices.Equal(got.byHost["dual.example"], []string{"192.0.2.1", "2001:db8::1"}) ||
		len(got.byRegion["dual.example"]["rack-7"]) != 0 {
		t.Fatalf("DNS: %+v %v", got, err)
	}
	tx, err := f.svc.begin(f.ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = checkGeoRegions(f.ctx, tx, site, []GeoRule{{Region: "region-first", Line: "line"}}); err != nil {
		t.Fatal(err)
	}
	if err = checkGeoRegions(f.ctx, tx, site, []GeoRule{{Region: "rack-7", Line: "line"}}); !errors.Is(err, ErrConflict) {
		t.Fatal("fault domain accepted as region")
	}
	tx.Rollback()
	other := f.clusterMachine("other", "rack-6")
	_, err = f.svc.PutPlacement(f.ctx, f.staff, site, "move", "1", PlacementInput{MachineID: other, CertificateSHA256: cert.SHA256})
	requireRule(t, err, "cluster_managed_placement")
	f.exec("UPDATE cdn_placements SET drain_since=UTC_TIMESTAMP(6) WHERE site_id=UNHEX(?)", site)
	got, err = readySteeringEndpoints(f.ctx, f.db, site)
	if err != nil || len(got.byHost) != 0 {
		t.Fatalf("draining replica still in DNS: %+v %v", got, err)
	}
}

func TestClusterPolicyAndConflictingIngressBlockApply(t *testing.T) {
	f := newFixture(t)
	site := f.verifiedSite("site", "blocked.example", origin(443)).Site.ID
	cert := f.certificate("blocked-cert")
	id := f.clusterMachine("blocked", "rack-a")
	a := cm(id, "192.0.2.1:443")
	b := cm(id, "192.0.2.2:443")
	first := f.cluster("first", a)
	second := f.cluster("second", b)
	in := DistributionInput{Pools: []string{first.ID, second.ID}, CertificateSHA256: cert.SHA256, MinReady: 1, MinDomains: 1}
	blocked := func(want string) {
		t.Helper()
		p, err := f.svc.PreviewDistribution(f.ctx, f.staff, site, in)
		if err != nil || !strings.Contains(strings.Join(p.Blockers, " "), want) {
			t.Fatalf("want %s: %+v %v", want, p, err)
		}
		if _, err = f.svc.ApplyDistribution(f.ctx, f.staff, site, mustID(t), p.Digest, in); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	}
	blocked("不同的监听")
	in.Pools = []string{first.ID}
	in.CertificateSHA256 = strings.Repeat("a", 64)
	blocked("证书")
	in.CertificateSHA256 = cert.SHA256
	f.exec(`INSERT INTO machine_resource_policies(machine_id,region,facility,allow_routing,allow_cdn,allow_proxy,capacity_mbps,cdn_mbps,proxy_mbps)
 VALUES(UNHEX(?),'hk','101',TRUE,FALSE,TRUE,1000,0,100)`, id)
	blocked("不足")
	f.count(0, "SELECT COUNT(*) FROM cdn_placements")
	f.count(0, "SELECT COUNT(*) FROM cdn_releases")
}
