package fleet

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"

	"edge.local/platform/apps/api/internal/machineresources"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
)

func TestMachineBudgetsMembershipAndImpact(t *testing.T) {
	db, ctx := fleetTestDB(t), t.Context()
	svc := New(db)
	actor, machine := id(), id()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff','operator@example.test',1)", actor)
	exec("INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','machine',UNHEX(REPEAT('00',16)))", id(), actor)
	exec("INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) VALUES(UNHEX(?),UNHEX(?),'hk-01','hk-a','online',1,'[]')", machine, scope)
	for _, drain := range []bool{true, false} {
		pid, mid := id(), id()
		exec("INSERT INTO machine_pools VALUES(UNHEX(?),?,'hk','[]','{}')", pid, pid)
		exec("INSERT INTO pool_members(id,machine_id,pool_id,drain,weight) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,1)", mid, machine, pid, drain)
		exec("INSERT INTO cdn_clusters(pool_id,org_id,revision) VALUES(UNHEX(?),UNHEX(?),1)", pid, scope)
		exec("INSERT INTO cdn_cluster_members(member_id,enabled,listeners,priority,site_limit) VALUES(UNHEX(?),TRUE,'[]',1,10)", mid)
	}
	cfg := Budget{Region: "hk", Facility: "a", Routing: true, Proxy: true, CDN: true, Capacity: 1000, ProxyRate: 400, CDNRate: 601}
	cmd := Command{Action: Configure, MachineID: machine, Policy: &cfg, Revision: 1}
	run := func(c Command, want error) {
		t.Helper()
		if _, err := svc.Execute(ctx, actor, id(), id(), c); !errors.Is(err, want) {
			t.Fatalf("action %s: %v (want %v)", c.Action, err, want)
		}
	}
	run(cmd, ErrInvalid)
	cfg.CDNRate = 600
	run(cmd, nil)
	run(cmd, ErrPrecondition)
	exec("INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),3,UNHEX(?),1,'preparing')", id(), scope, machine, id())
	cmd.Revision = 2
	cfg.CDN = false
	cfg.CDNRate = 0
	run(cmd, ErrConflict)
	res, err := svc.Resources(ctx, machine)
	if err != nil || res.Revision != "2" || !res.Configured || res.Policy.CDNRate != 600 || res.Impact.Pending != 1 || res.Impact.Confirmation == "" || len(res.Clusters) != 2 {
		t.Fatal(res, err)
	}
	run(Command{Action: Drain, MachineID: machine}, ErrPrecondition)
	run(Command{Action: Drain, MachineID: machine, Confirmation: res.Impact.Confirmation}, nil)
	run(Command{Action: Undrain, MachineID: machine}, nil)
	next, err := svc.Resources(ctx, machine)
	if err != nil || len(next.Clusters) != 2 || next.Clusters[0].Draining == next.Clusters[1].Draining {
		t.Fatal(err, next)
	}
	if _, err = svc.Resources(ctx, id()); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestCrossModuleListenerClaims(t *testing.T) {
	db, ctx := fleetTestDB(t), t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	machine, cdn := fleetRandom(16), fleetRandom(16)
	if _, err = tx.ExecContext(ctx, "INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) VALUES(?,UNHEX(?),'edge','hk','online',1,'[]')", machine, scope); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state) VALUES(?,UNHEX(?),?,3,?,1,'preparing')", cdn, scope, machine, cdn); err != nil {
		t.Fatal(err)
	}
	listener := &artifact.Listener{Address: netip.IPv6Unspecified().AsSlice(), Port: 8443, Transport: artifact.Listener_TCP}
	reserve := func(rev uint64) {
		t.Helper()
		if err := machineresources.Reserve(ctx, tx, machine, cdn, 3, rev, []*artifact.Listener{listener}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(port int, transport string, want error) {
		t.Helper()
		if err := machineresources.CheckPort(ctx, tx, hex.EncodeToString(machine), "127.0.0.1", transport, port, 4); !errors.Is(err, want) {
			t.Fatalf("%d %s: %v want %v", port, transport, err, want)
		}
	}
	reserve(1)
	check(8443, "tcp", machineresources.ErrConflict)
	check(8443, "udp", nil)
	version := &control.Version{Target: &control.Target{AssignmentId: cdn}, Revision: 1}
	if _, err := tx.ExecContext(ctx, "UPDATE assignments SET active_rev=1 WHERE id=?", cdn); err != nil {
		t.Fatal(err)
	}
	if err := machineresources.Settle(ctx, tx, version, true); err != nil {
		t.Fatal(err)
	}
	listener.Port = 8444
	reserve(2)
	version.Revision = 2
	if err := machineresources.Settle(ctx, tx, version, false); err != nil {
		t.Fatal(err)
	}
	check(8443, "tcp", machineresources.ErrConflict)
	check(8444, "tcp", nil)
	listener.Ipv6Only = true
	reserve(3)
	check(8444, "tcp", nil)
	if _, err := tx.ExecContext(ctx, `INSERT INTO machine_network_inventory VALUES(?,0,'{"sockets":[{"address":"127.0.0.1","port":8080,"transport":"udp"}]}',UTC_TIMESTAMP(6))`, machine); err != nil {
		t.Fatal(err)
	}
	check(8080, "udp", machineresources.ErrConflict)
}
