package provision

import (
	"testing"

	"edge.local/platform/apps/api/internal/machineresources"
)

func TestStoppedProxyReapsOnlyExpiredUnsharedClaims(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	for _, key := range []string{"first", "second"} {
		if _, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, key, ReleaseInput{}); err != nil {
			t.Fatal(err)
		}
	}
	reap := func(want int) {
		t.Helper()
		tx, err := begin(f.ctx, f.db, true)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err = machineresources.ReapStoppedProxy(f.ctx, tx, mustDecode(f.machine)); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		f.count(want, "SELECT COUNT(*) FROM listener_claims WHERE assignment_id=UNHEX(?)", f.machine)
	}
	f.exec("UPDATE proxy_endpoint_placements SET enabled=FALSE WHERE endpoint_id=UNHEX(?)", n.EndpointID)
	f.exec("UPDATE singbox_releases SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE revision=2")
	f.exec("DELETE FROM singbox_controls WHERE machine_id=UNHEX(?)", f.machine)
	reap(1) // A previously signed release still has time remaining.
	f.exec("UPDATE singbox_releases SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	f.exec("UPDATE proxy_endpoint_placements SET enabled=TRUE WHERE endpoint_id=UNHEX(?)", n.EndpointID)
	reap(1)
	f.exec("UPDATE proxy_endpoint_placements SET enabled=FALSE WHERE endpoint_id=UNHEX(?)", n.EndpointID)
	f.exec(`INSERT INTO singbox_controls(machine_id,revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),2,300,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, f.machine)
	reap(1)
	f.exec("DELETE FROM singbox_controls WHERE machine_id=UNHEX(?)", f.machine)
	f.exec("INSERT INTO forward_control(id,machine_id,http_port,socks_port) VALUES(1,UNHEX(?),1080,1081)", f.machine)
	reap(1)
	f.exec("DELETE FROM forward_control WHERE machine_id=UNHEX(?)", f.machine)
	// A separate address on the same transport and port still uses its lock.
	cdn := testOpaqueHex(t)
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),3,UNHEX(?),1,1,'active')`, cdn, PlatformScopeID, f.machine, cdn)
	f.exec(`INSERT INTO listener_claims(id,assignment_id,machine_id,netns_id,transport,port,bind_ip,v6_only,status,plan_revision)
 SELECT RANDOM_BYTES(16),UNHEX(?),machine_id,netns_id,transport,port,INET6_ATON('127.0.0.2'),FALSE,'active',1
 FROM listener_claims WHERE assignment_id=UNHEX(?)`, cdn, f.machine)
	f.exec(`INSERT INTO port_locks(machine_id,netns_id,transport,port)
 SELECT machine_id,netns_id,'udp',port FROM port_locks WHERE machine_id=UNHEX(?)`, f.machine)
	f.count(2, "SELECT COUNT(*) FROM port_locks WHERE machine_id=UNHEX(?)", f.machine)
	reap(0)
	reap(0)
	f.count(1, "SELECT COUNT(*) FROM listener_claims WHERE assignment_id=UNHEX(?)", cdn)
	f.count(1, "SELECT COUNT(*) FROM port_locks WHERE machine_id=UNHEX(?) AND transport='tcp'", f.machine)
	f.count(0, "SELECT COUNT(*) FROM port_locks WHERE machine_id=UNHEX(?) AND transport='udp'", f.machine)
	f.count(2, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=UNHEX(?)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE id=UNHEX(?)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM proxy_nodes WHERE id=UNHEX(?)", n.ID)
}
