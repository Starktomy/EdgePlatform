package provision

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"edge.local/platform/apps/api/internal/proxycontrol"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

func TestEgressSelectionAndIsolation(t *testing.T) {
	f := newProvisionFixture(t)
	ctx, s := f.ctx, f.svc
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	want := func(err, expected error) {
		t.Helper()
		if !errors.Is(err, expected) {
			t.Fatalf("expected %v, got %v", expected, err)
		}
	}
	_, err := s.CreateEgressPool(ctx, testOpaqueHex(t), "create", "test", "west", false)
	want(err, ErrDenied)
	_, err = s.CreateEgressPool(ctx, f.staff, "exclusive", "test", "west", true)
	want(err, ErrInvalid)
	pool, err := s.CreateEgressPool(ctx, f.staff, "create", "test", "west", false)
	check(err)
	id, err := s.CreateEgressPool(ctx, f.staff, "create", "test", "west", false)
	check(err)
	if id != pool {
		t.Fatal("pool changed on retry")
	}
	_, err = s.CreateEgressPool(ctx, f.staff, "create", "test2", "west", false)
	want(err, ErrConflict)
	m := EgressInput{MachineID: f.machine, IPv4: "192.0.2.42", IPv6: "2001:db8::42"}
	f.exec("UPDATE machines SET org_id=UNHEX(?) WHERE id=UNHEX(?)", testOpaqueHex(t), f.machine)
	_, err = s.AddEgressMember(ctx, f.staff, "foreign", pool, m)
	want(err, ErrNotFound)
	f.exec("UPDATE machines SET org_id=UNHEX(?) WHERE id=UNHEX(?)", PlatformScopeID, f.machine)
	for _, addr := range []string{"::ffff:192.0.2.42", "fe80::2%eth0", "fe80::2", "127.0.0.2", "::1", "ff02::1"} {
		_, err = s.AddEgressMember(ctx, f.staff, "invalid", pool, EgressInput{MachineID: f.machine, IPv4: m.IPv4, IPv6: addr})
		want(err, ErrInvalid)
	}
	member, err := s.AddEgressMember(ctx, f.staff, "add", pool, m)
	check(err)
	rows, err := s.EgressMembers(ctx, f.staff, pool, "", 1)
	check(err)
	if len(rows) != 1 || rows[0].ID != member || rows[0].EgressInput != m {
		t.Fatalf("members %+v", rows)
	}
	pools, err := s.EgressPools(ctx, f.staff, "", 1)
	check(err)
	if len(pools) != 1 || pools[0].Members != 1 {
		t.Fatalf("pools %+v", pools)
	}
	_, err = s.RemoveEgressPool(ctx, f.staff, "nonempty", pool)
	want(err, ErrConflict)
	_, err = s.SelectEgressPool(ctx, f.staff, "bad-machine", testOpaqueHex(t), member, 1)
	want(err, ErrNotFound)
	f.exec(`INSERT INTO singbox_controls(machine_id,revision,active_revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),5,5,120,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, f.machine)
	read := func() ProxyMachine {
		list, err := s.ProxyMachines(ctx, f.staff, "", 2)
		check(err)
		if len(list) != 1 || list[0].ID != f.machine || list[0].Ready {
			t.Fatal("wrong proxy machine inventory")
		}
		return list[0]
	}
	compile := func() (*artifact.ProxyPlan, error) {
		tx, err := f.db.BeginTx(ctx, nil)
		check(err)
		defer tx.Rollback()
		plan := &artifact.ProxyPlan{Access: &access.AccessBundle{Upsert: []*access.Binding{{PrincipalId: mustDecode(f.principal)}}}}
		return plan, proxycontrol.ApplyEgressTx(ctx, tx, mustDecode(f.machine), plan)
	}
	plan, err := compile()
	check(err)
	if plan.Egress != nil || len(plan.EgressPolicyRef) != 0 {
		t.Fatal("registering an address changed the default route")
	}
	before := read()
	if before.Desired != 5 || before.Revision != 1 || before.PoolID != "" {
		t.Fatal("selection before activation")
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, e := s.SelectEgressPool(ctx, f.staff, "switch", f.machine, member, 1); results <- e }()
	}
	check(<-results)
	check(<-results)
	if got := read(); got.Desired != 6 || got.Active != 5 || got.Revision != 2 || got.PoolID != pool {
		t.Fatalf("bad selection: %+v", got)
	}
	plan, err = compile()
	check(err)
	if !bytes.Equal(plan.EgressPolicyRef, mustDecode(pool)) || !bytes.Equal(plan.Egress.GetIpv4(), netip.MustParseAddr(m.IPv4).AsSlice()) || !bytes.Equal(plan.Egress.GetIpv6(), netip.MustParseAddr(m.IPv6).AsSlice()) {
		t.Fatal("wrong signed source pair")
	}
	_, err = s.RemoveEgressMember(ctx, f.staff, "active", pool, member)
	want(err, ErrConflict)
	f.exec("UPDATE egress_addresses SET state='draining' WHERE id=UNHEX(?)", member)
	_, err = compile()
	want(err, proxycontrol.ErrInvalid)
	_, err = s.SelectEgressPool(ctx, f.staff, "stale", f.machine, "", 1)
	want(err, ErrPrecondition)
	_, err = s.SelectEgressPool(ctx, f.staff, "default", f.machine, "", 2)
	check(err)
	plan, err = compile()
	check(err)
	if plan.Egress != nil || len(plan.EgressPolicyRef) != 0 {
		t.Fatal("unselected managed address leaked into the legacy picker")
	}
	_, err = s.RemoveEgressMember(ctx, f.staff, "remove", pool, member)
	check(err)
	next, err := s.AddEgressMember(ctx, f.staff, "replace", pool, m)
	check(err)
	_, err = s.SelectEgressPool(ctx, f.staff, "removed", f.machine, member, 3)
	want(err, ErrNotFound)
	_, err = s.RemoveEgressMember(ctx, f.staff, "different", pool, member)
	want(err, ErrNotFound)
	_, err = s.RemoveEgressMember(ctx, f.staff, "new-delete", pool, next)
	check(err)
	_, err = s.RemoveEgressPool(ctx, f.staff, "gone", pool)
	check(err)
	f.count(2, "SELECT COUNT(*) FROM platform_audit WHERE action='egress.select'")
}

func TestForwardPoolChangeQueuesNewRevision(t *testing.T) {
	f := newProvisionFixture(t)
	f.exec("UPDATE machines SET org_id=UNHEX(?),capabilities='[]' WHERE id=UNHEX(?)", PlatformScopeID, f.machine)
	f.exec("INSERT INTO forward_control(id,machine_id,http_port,socks_port) VALUES(1,UNHEX(?),18080,18081)", f.machine)
	pool, err := f.svc.CreateEgressPool(f.ctx, f.staff, "new", "Forward", "test", false)
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.svc.AddEgressMember(f.ctx, f.staff, "add", pool, EgressInput{MachineID: f.machine, IPv4: "127.0.0.2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.SelectEgressPool(f.ctx, f.staff, "activate", f.machine, id, 1); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM forward_control WHERE revision=2 AND active_revision=0 AND ready_until IS NULL")
	f.count(0, "SELECT COUNT(*) FROM singbox_controls")
}
