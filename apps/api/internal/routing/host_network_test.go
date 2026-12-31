package routing

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
)

func (f *routingFixture) hostWorker(machine []byte) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, `UPDATE machines SET capabilities='["host_network_v1","routing_bird_v1"]' WHERE id=?`, machine); err != nil {
		f.t.Fatal(err)
	}
	_, err := f.db.ExecContext(f.ctx, `INSERT INTO machine_worker_health(machine_id,module,reachable,ready,build_id,features,
 reason_code,last_probe_unix_ms,updated_at) VALUES(?,2,1,0,'edge-router',JSON_ARRAY('host_network_v1',?),'',?,UTC_TIMESTAMP(6))`,
		machine, "wg_public_"+base64.RawURLEncoding.EncodeToString(randomTestBytes(32)), time.Now().UnixMilli())
	if err != nil {
		f.t.Fatal(err)
	}
}

func TestIndependentAccessRequiresHostPlansAndBothReleases(t *testing.T) {
	f := newRoutingFixture(t)
	second := randomTestBytes(16)
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'access-leaf','test','online',1,'[]')`, second, f.org); err != nil {
		t.Fatal(err)
	}
	draft := func(m []byte, key string) Change {
		f.hostWorker(m)
		c, err := f.svc.CreateChange(f.ctx, f.author, key, hex.EncodeToString(m), Config{HostNetwork: true, Enabled: true, LocalASN: 64512, FIBMode: "none"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	l, r := draft(f.machine, "left"), draft(second, "right")
	if _, err := f.db.ExecContext(f.ctx, `UPDATE machines SET capabilities='["host_network_v1"]' WHERE id=?`, second); err != nil {
		t.Fatal(err)
	}
	machines, err := f.svc.ListRouterMachines(f.ctx, f.author)
	if err != nil {
		t.Fatal(err)
	}
	var leaf bool
	for _, machine := range machines {
		if machine.ID == hex.EncodeToString(second) {
			leaf = machine.HostOnly
		}
	}
	if !leaf {
		t.Fatal("missing access-only capability")
	}
	link := LinkInput{LeftPlan: l.PlanID, RightPlan: r.PlanID, LeftEndpointIP: "10.57.0.1", RightEndpointIP: "10.57.0.2",
		LeftPort: 51825, RightPort: 51826, LeftTunnel: "10.22.0.1/32", RightTunnel: "10.22.0.2/32",
		LeftAllowed: []string{"10.22.0.2/32"}, RightAllowed: []string{"10.22.0.1/32"}, MTU: 1400}
	if _, err := f.svc.CreateLink(f.ctx, f.author, link); !errors.Is(err, ErrConflict) {
		t.Fatalf("backbone BGP bypass: %v", err)
	}
	link.Service = true
	link.LeftAllowed = []string{"10.0.0.0/8"}
	if _, err := f.svc.CreateLink(f.ctx, f.author, link); !errors.Is(err, ErrInvalid) {
		t.Fatalf("broad access allowed: %v", err)
	}
	link.LeftAllowed = []string{"10.22.0.2/32"}
	created, err := f.svc.CreateLink(f.ctx, f.author, link)
	if err != nil || !created.Service {
		t.Fatalf("create host link: %+v %v", created, err)
	}
	approve := func(old Change) Change {
		c, err := f.svc.GetChange(f.ctx, f.author, old.ID)
		if err != nil || c.Digest == old.Digest {
			t.Fatalf("digest not refreshed: %v", err)
		}
		for _, actor := range []string{f.reviewer1, f.reviewer2} {
			c, err = f.svc.ApproveChange(f.ctx, actor, c.ID, c.Digest, "approve", "service only")
			if err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	l, r = approve(l), approve(r)
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "one", l.ID, ReleaseInput{Digest: l.Digest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("single-end release: %v", err)
	}
	result, err := f.svc.PublishLinkedRelease(f.ctx, f.reviewer1, "both", l.ID, l.Digest, map[string]string{r.ID: r.Digest}, time.Minute)
	if err != nil || len(result.Members) != 2 {
		t.Fatalf("release %+v: %v", result, err)
	}
	tx, err := f.svc.begin(f.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	p, err := f.svc.buildPlanTx(f.ctx, tx, mustHex(l.PlanID))
	if err != nil || p.Intent.Engine != control.RoutingIntent_HOST_NETWORK_V1 || p.Intent.BgpEnabled || len(p.Links) != 0 || len(p.ServiceTunnels) != 1 {
		t.Fatalf("wrong plan %+v %v", p, err)
	}
	_ = tx.Rollback()
	for _, item := range []Change{l, r} {
		if _, err = f.db.ExecContext(f.ctx, `UPDATE routing_releases SET verified=1,receipt_id=?,executed_under_epoch=1,
 received_at=UTC_TIMESTAMP(6) WHERE change_id=UNHEX(?)`, randomTestBytes(16), item.ID); err != nil {
			t.Fatal(err)
		}
		if _, err = f.db.ExecContext(f.ctx, `UPDATE change_sets SET state='committed' WHERE id=UNHEX(?)`, item.ID); err != nil {
			t.Fatal(err)
		}
	}
	rollback, err := f.svc.RollbackLinked(f.ctx, f.author, "wg-rollback", l.ID, "1", r.ID, "1", "restore access", time.Hour)
	if err != nil || len(rollback.Changes) != 2 || rollback.LinkID == created.ID {
		t.Fatalf("service rollback: %+v %v", rollback, err)
	}
}

func TestHostAddressApprovalAndUnresolvedOwnership(t *testing.T) {
	f := newRoutingFixture(t)
	grant, err := f.svc.AuthorizePrefix(f.ctx, f.author, PrefixAuthorizationInput{Prefix: "12.34.56.0/24", OriginASN: 64512, MaxLen: 24, Purpose: "test", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{HostNetwork: true, Enabled: true, LocalASN: 64512, RouterID: "192.0.2.1", FIBMode: "none", HostAddresses: []HostAddress{{
		Address: "12.34.56.10", Mode: "dummy", Prefix: grant.Prefix, AuthorizationID: grant.ID}}}
	c := f.approvedChange(f.machine, cfg, "bind")
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "publish1", c.ID, ReleaseInput{Digest: c.Digest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("old worker: %v", err)
	}
	f.hostWorker(f.machine)
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "publish1", c.ID, ReleaseInput{Digest: c.Digest}); err != nil {
		t.Fatal(err)
	}
	second := randomTestBytes(16)
	if _, err = f.db.ExecContext(f.ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'other-leaf','test','online',1,'[]')`, second, f.org); err != nil {
		t.Fatal(err)
	}
	f.hostWorker(second)
	secondChange := f.approvedChange(second, cfg, "other")
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "publish2", secondChange.ID, ReleaseInput{Digest: secondChange.Digest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate unicast address: %v", err)
	}
	tx, err := f.svc.begin(f.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	prior := Config{Enabled: true, LocalASN: 64512, BGPEnabled: true, FIBMode: "filtered"}
	if err := preserveHostRollback(f.ctx, tx, f.machine, &prior); err != nil || !prior.HostNetwork || prior.FIBMode != "filtered" {
		t.Fatal("lost explicit host opt-in on rollback", err)
	}
	if _, err := VIPIngressTx(f.ctx, tx, netip.MustParseAddr("12.34.56.10")); !errors.Is(err, ErrConflict) {
		t.Fatalf("unverified address admitted: %v", err)
	}
}

func TestAnycastCoverage(t *testing.T) {
	addr := HostAddress{Address: "12.34.56.10", Prefix: "12.34.56.0/24", Mode: "dummy", AnycastGroup: "hk", AuthorizationID: "grant", ProbePort: 443}
	p := ingressPlan{machine: "a", org: "org", summary: PlanSummary{Peers: []peerSummary{{ExportPrefixes: []string{addr.Prefix}}}, HostAddresses: []HostAddress{addr}}}
	q := p
	q.machine = "b"
	if err := checkDelivery(p, []ingressPlan{q}); err != nil {
		t.Fatal(err)
	}
	q.summary.HostAddresses = nil
	for _, pair := range [][2]ingressPlan{{p, q}, {q, p}} {
		if err := checkDelivery(pair[0], pair[1:]); !errors.Is(err, ErrConflict) {
			t.Fatal("missing VIP on shared origin accepted")
		}
	}
	q.summary.HostAddresses = []HostAddress{addr}
	q.summary.HostAddresses[0].AnycastGroup = "other"
	if err := checkDelivery(p, []ingressPlan{q}); !errors.Is(err, ErrConflict) {
		t.Fatal("cross-group anycast accepted")
	}
}

func TestUnmanagedVIPPreservesLegacyLookup(t *testing.T) {
	vip := netip.MustParseAddr("12.34.56.10")
	legacy := ingressPlan{summary: PlanSummary{Peers: []peerSummary{{ExportPrefixes: []string{"12.34.56.0/24"}}}}}
	if ids, err := lookupVIP(t.Context(), nil, []ingressPlan{legacy}, vip); err != nil || len(ids) != 0 {
		t.Fatal("legacy-only origin rejected", ids, err)
	}
	managed := legacy
	managed.summary.HostNetwork = true
	if _, err := lookupVIP(t.Context(), nil, []ingressPlan{managed, legacy}, vip); !errors.Is(err, ErrConflict) {
		t.Fatal("managed origin admitted without exact coverage", err)
	}
}
