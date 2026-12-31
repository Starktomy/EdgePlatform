package fleet

import (
	"errors"
	"testing"
)

func TestMaintenanceFiltersAndRevisions(t *testing.T) {
	db := fleetTestDB(t)
	s, ctx := New(db), t.Context()
	staff, node := id(), id()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff','a@example.test',1)", staff)
	exec("INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','superadmin',UNHEX(REPEAT('00',16)))", id(), staff)
	exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) VALUES
 (UNHEX(?),UNHEX(?),'node','dc-a','online',1,'["singbox_v1"]'),
 (UNHEX(?),UNHEX(?),'secondary','dc-b','created',1,'[]'),
 (UNHEX(?),UNHEX(?),'outside','dc-c','created',1,'[]')`, node, scope, id(), scope, id(), id())
	stats, err := s.Summary(ctx)
	if err != nil || stats.Total != 2 || stats.Online != 0 || stats.Offline != 1 || stats.Pending != 1 {
		t.Fatal(stats, err)
	}
	cmd := Command{Action: Edit, MachineID: node, Name: "edge-test", FaultDomain: "cn-b", Revision: 1}
	if _, err = s.Execute(ctx, id(), "bad", id(), cmd); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = s.Execute(ctx, staff, "edit", id(), cmd); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.Execute(ctx, staff, "stale", id(), cmd); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	items, err := s.SearchMachines(ctx, "", 1, MachineFilter{Search: "EdgE", Capability: "singbox_v1", Lifecycle: "unknown"})
	if err != nil || len(items) != 1 || items[0].ID != node || items[0].Revision != "2" {
		t.Fatal(items, err)
	}
	if _, err = s.SearchMachines(ctx, "", 1, MachineFilter{Lifecycle: "anything"}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),4,UNHEX(?),2,1,'degraded')`, id(), scope, node, id())
	deployments, err := s.Deployments(ctx, node, "", 1)
	if err != nil || len(deployments) != 1 || deployments[0].Module != "proxy" || deployments[0].Active != "1" || deployments[0].Desired != "2" {
		t.Fatal(deployments, err)
	}
}
