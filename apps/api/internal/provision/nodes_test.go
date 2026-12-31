package provision

import (
	"errors"
	"testing"
)

func newTestNode(t *testing.T, f *provisionFixture) NodeRecord {
	t.Helper()
	svc, err := f.svc.CreateService(f.ctx, f.staff, "node-svc", CreateServiceInput{Name: "local", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t), LinkTransport: "tcp", SecurityMode: "none"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := f.svc.CreateEndpoint(f.ctx, f.staff, "node-ep", CreateEndpointInput{NodeName: "HK 01", ServiceID: svc.ID, MachineID: f.machine, ListenPort: 18443, Host: "127.0.0.1", Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := f.svc.NodesPage(f.ctx, f.staff, f.machine, "", 5)
	if err != nil || len(nodes) != 1 || nodes[0].ID != e.NodeID || nodes[0].Name != "HK 01" || nodes[0].Ready || nodes[0].Revision != 1 {
		t.Fatalf("new node %+v: %v", nodes, err)
	}
	return nodes[0]
}

func TestNodeEditsPreserveCredentialsAndStopFinalLease(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	on := true
	edit := NodeEdit{Name: "primary", Weight: 7, Enabled: &on, ListenPort: 18443, EndpointRevision: 1, Aliases: []NodeAlias{{Host: "127.0.0.2", Port: 444}}}
	apply := func(actor, key string, revision uint64, want error) {
		t.Helper()
		if _, err := f.svc.UpdateNode(f.ctx, actor, key, n.ID, revision, edit); !errors.Is(err, want) {
			t.Fatalf("%s: %v want %v", key, err, want)
		}
	}
	apply(f.principal, "deny", 1, ErrDenied)
	apply(f.staff, "edit", 1, nil)
	apply(f.staff, "edit", 1, nil)
	apply(f.staff, "stale", 1, ErrPrecondition)
	nodes, err := f.svc.NodesPage(f.ctx, f.staff, "", "", 1)
	if err != nil || len(nodes) != 1 || len(nodes[0].Aliases) != 1 || nodes[0].Aliases[0] != edit.Aliases[0] || nodes[0].Weight != 7 {
		t.Fatalf("%+v: %v", nodes, err)
	}
	edit.Aliases[0].Host = "example.com"
	apply(f.staff, "public", 2, ErrInvalid)
	edit.Aliases[0] = NodeAlias{Host: "127.0.0.1", Port: 443}
	apply(f.staff, "duplicate", 2, ErrConflict)
	if _, err = f.svc.UpdateEndpointAddress(f.ctx, f.staff, "shadow", n.EndpointID, 1, "127.0.0.2", 444); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM proxy_node_aliases WHERE port=444")
	if _, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "v1", ReleaseInput{}); err != nil {
		t.Fatal(err)
	}
	edit.Aliases = []NodeAlias{}
	on = false
	apply(f.staff, "stop", 2, nil)
	f.count(0, "SELECT COUNT(*) FROM proxy_endpoint_targets")
	f.count(0, "SELECT COUNT(*) FROM singbox_controls")
	f.count(1, "SELECT COUNT(*) FROM singbox_releases WHERE sealed_artifact IS NULL")
	on = true
	apply(f.staff, "restart", 3, nil)
	release, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "v2", ReleaseInput{})
	if err != nil || release.Revision != "2" {
		t.Fatalf("restart %+v %v", release, err)
	}
	f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE generation=1")
	f.count(3, "SELECT COUNT(*) FROM platform_audit WHERE action='proxy.node.update'")
}

func verifyTestNode(t *testing.T, f *provisionFixture, machine string) {
	t.Helper()
	f.exec("UPDATE machines SET lifecycle='online',session_epoch=1 WHERE id=UNHEX(?)", machine)
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,UNHEX(?),1,UNHEX(?),cert_digest,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR FROM machine_credentials WHERE machine_id=UNHEX(?)`, testOpaqueHex(t), testOpaqueHex(t), machine)
	f.exec("UPDATE singbox_controls SET active_revision=revision,ready_until=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE machine_id=UNHEX(?)", machine)
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active' WHERE machine_id=UNHEX(?)", machine)
	f.exec("UPDATE singbox_releases SET verified=TRUE,received_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)", machine)
	f.exec("UPDATE proxy_endpoint_targets SET ready_until=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE assignment_id=UNHEX(?)", machine)
	f.exec("UPDATE proxy_endpoints e JOIN proxy_endpoint_targets t ON t.endpoint_id=e.id SET e.published_revision=e.catalog_revision WHERE t.assignment_id=UNHEX(?)", machine)
}

func TestNodeMigrationIsVerifiedAndReversible(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	destination := testOpaqueHex(t)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'destination','remote','enrolled',0,1,'["singbox_v1"]')`, destination, PlatformScopeID)
	move := func(action, key string, rev uint64, want error) {
		t.Helper()
		input := NodeMove{Action: action, Revision: rev, EndpointRevision: 1}
		if action == "prepare" {
			input.Target = destination
			input.ListenPort = 20443
		}
		if action == "switch" || action == "rollback" {
			input.ExternalVerified = true
		}
		if action == "finish" {
			input.Drained = true
		}
		if _, err := f.svc.MigrateNode(f.ctx, f.staff, key, n.ID, input); !errors.Is(err, want) {
			t.Fatalf("%s: %v want %v", key, err, want)
		}
	}
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "source", ReleaseInput{}); err != nil {
		t.Fatal(err)
	}
	verifyTestNode(t, f, f.machine)
	move("prepare", "missing", 1, ErrConflict)
	f.count(1, "SELECT COUNT(*) FROM proxy_endpoint_placements")
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 SELECT RANDOM_BYTES(32),UNHEX(?),public_key_digest,leaf_der,UNHEX(?),request_digest,auth_epoch,expires_at
 FROM machine_credentials WHERE machine_id=UNHEX(?)`, destination, testOpaqueHex(t), f.machine)
	move("prepare", "prepare", 1, nil)
	move("prepare", "prepare", 1, nil)
	move("switch", "unverified", 2, ErrConflict)
	f.count(1, "SELECT COUNT(*) FROM proxy_nodes WHERE machine_id=UNHEX(?)", f.machine)
	f.count(2, "SELECT COUNT(*) FROM proxy_endpoint_placements")
	move("cancel", "cancel", 2, nil)
	f.count(1, "SELECT COUNT(*) FROM proxy_endpoint_placements")
	move("prepare", "next", 3, nil)
	verifyTestNode(t, f, destination)
	nodes, err := f.svc.NodesPage(f.ctx, f.staff, destination, "", 10)
	if err != nil || len(nodes) != 1 || nodes[0].Migration == nil || !nodes[0].Migration.TargetReady || nodes[0].Migration.Switched || !nodes[0].Ready {
		t.Fatalf("prepared node %+v %v", nodes, err)
	}
	f.exec("UPDATE proxy_services SET min_ready=2 WHERE id=UNHEX(?)", n.ServiceID)
	move("switch", "insufficient-coverage", 4, ErrConflict)
	f.exec("UPDATE proxy_services SET min_ready=1 WHERE id=UNHEX(?)", n.ServiceID)
	move("switch", "switch", 4, nil)
	move("rollback", "rollback", 5, nil)
	f.count(1, "SELECT COUNT(*) FROM proxy_nodes WHERE machine_id=UNHEX(?)", f.machine)
	move("switch", "switch2", 6, nil)
	f.count(1, "SELECT COUNT(*) FROM proxy_nodes WHERE machine_id=UNHEX(?)", destination)
	move("finish", "drain", 7, nil)
	f.count(0, "SELECT COUNT(*) FROM proxy_node_migrations")
	f.count(1, "SELECT COUNT(*) FROM proxy_endpoint_placements WHERE machine_id=UNHEX(?) AND endpoint_id=UNHEX(?) AND listen_port=20443", destination, n.EndpointID)
	f.count(0, "SELECT COUNT(*) FROM proxy_endpoint_placements WHERE machine_id=UNHEX(?)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=UNHEX(?)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM proxy_nodes WHERE id=UNHEX(?) AND machine_id=UNHEX(?) AND revision=8", n.ID, destination)
	replay, err := f.svc.CreateEndpoint(f.ctx, f.staff, "node-ep", CreateEndpointInput{NodeName: "HK 01", ServiceID: n.ServiceID, MachineID: f.machine, ListenPort: 18443, Host: "127.0.0.1", Port: 443})
	if err != nil || replay.NodeID != n.ID || replay.MachineID != destination {
		t.Fatalf("idempotent replay after migration: %+v %v", replay, err)
	}
}

func TestForeignMachineNotAssignable(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	f.exec("UPDATE machines SET org_id=UNHEX(?) WHERE id=UNHEX(?)", testOpaqueHex(t), f.machine)
	nodes, err := f.svc.NodesPage(f.ctx, f.staff, f.machine, "", 1)
	if err != nil || len(nodes) != 0 {
		t.Fatal(nodes, err)
	}
	_, err = f.svc.CreateEndpoint(f.ctx, f.staff, "foreign", CreateEndpointInput{Host: "127.0.0.1", Port: 445, ListenPort: 18000, ServiceID: n.ServiceID, MachineID: f.machine})
	if !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "foreign-publish", ReleaseInput{}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}

func TestNodeQuotaHandoffRequiresConfirmationAndRestoresSource(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "group", CreateGroupInput{Name: "test", Region: "a", EndpointIDs: []string{n.EndpointID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "right", GrantRightInput{GroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "initial", ReleaseInput{}); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?)", f.machine)
	dest := testOpaqueHex(t)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'destination','remote','online',1,1,'["singbox_v1"]')`, dest, PlatformScopeID)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 SELECT RANDOM_BYTES(32),UNHEX(?),public_key_digest,leaf_der,UNHEX(?),request_digest,auth_epoch,expires_at
 FROM machine_credentials WHERE machine_id=UNHEX(?)`, dest, testOpaqueHex(t), f.machine)
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,UNHEX(?),1,UNHEX(?),cert_digest,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR FROM machine_credentials WHERE machine_id=UNHEX(?)`, testOpaqueHex(t), testOpaqueHex(t), dest)
	try := func(input NodeMove, want error) {
		t.Helper()
		input.EndpointRevision = 1
		if _, err := f.svc.MigrateNode(f.ctx, f.staff, testOpaqueHex(t), n.ID, input); !errors.Is(err, want) {
			t.Fatalf("%s: %v want %v", input.Action, err, want)
		}
	}
	try(NodeMove{Action: "prepare", Revision: 1, Target: dest, ListenPort: 28443}, nil)
	f.count(0, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?)", dest)
	f.exec("UPDATE singbox_controls SET active_revision=revision,ready_until=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE machine_id=UNHEX(?)", dest)
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active' WHERE machine_id=UNHEX(?)", dest)
	f.exec("UPDATE singbox_releases SET verified=TRUE,received_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)", dest)
	f.exec("UPDATE proxy_endpoint_targets SET ready_until=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE assignment_id=UNHEX(?)", dest)
	try(NodeMove{Action: "switch", Revision: 2, ExternalVerified: true}, ErrConflict)
	try(NodeMove{Action: "handoff", Revision: 2}, ErrInvalid)
	f.count(1, "SELECT COUNT(*) FROM proxy_node_migrations WHERE quota_handoff_at IS NULL")
	try(NodeMove{Action: "handoff", Revision: 2, AcceptInterruption: true}, ErrConflict)
	verifyTestNode(t, f, f.machine)
	f.exec("UPDATE proxy_release_bindings SET valid_until=UTC_TIMESTAMP(6) WHERE assignment_id=UNHEX(?)", f.machine)
	try(NodeMove{Action: "handoff", Revision: 2, AcceptInterruption: true}, ErrConflict)
	f.exec("UPDATE proxy_release_bindings SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 4 MINUTE WHERE assignment_id=UNHEX(?)", f.machine)
	try(NodeMove{Action: "handoff", Revision: 2, AcceptInterruption: true}, nil)
	release, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "drain", ReleaseInput{})
	if err != nil {
		t.Fatal(err)
	}
	f.count(0, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?) AND revision=?", f.machine, release.Revision)
	f.count(1, "SELECT COUNT(*) FROM quota_grants WHERE state='active' AND assignment_id=UNHEX(?)", f.machine)
	try(NodeMove{Action: "retry", Revision: 3}, nil)
	f.count(0, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?)", dest)
	try(NodeMove{Action: "cancel", Revision: 4}, nil)
	release, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "recover", ReleaseInput{})
	if err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?) AND revision=?", f.machine, release.Revision)
	f.count(1, "SELECT COUNT(*) FROM quota_grants WHERE state='active' AND assignment_id=UNHEX(?)", f.machine)
	f.count(0, "SELECT COUNT(*) FROM proxy_node_migrations")
}

func TestNodeCanExplicitlyJoinVersionedGroup(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "g", CreateGroupInput{Name: "group", Region: "eu", EndpointIDs: []string{n.EndpointID}})
	if err != nil {
		t.Fatal(err)
	}
	input := CreateEndpointInput{NodeName: "second", ServiceID: n.ServiceID, MachineID: n.MachineID, Host: "127.0.0.2", Port: 443, ListenPort: 19080, GroupID: group.ID, GroupRevision: 1}
	ep, err := f.svc.CreateEndpoint(f.ctx, f.staff, "second", input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.CreateEndpoint(f.ctx, f.staff, "second", input); err != nil {
		t.Fatal(err)
	}
	f.count(2, "SELECT COUNT(*) FROM proxy_group_members WHERE group_id=UNHEX(?)", group.ID)
	f.count(1, "SELECT COUNT(*) FROM proxy_group_members WHERE endpoint_id=UNHEX(?)", ep.ID)
	input.ListenPort++
	input.Port++
	if _, err = f.svc.CreateEndpoint(f.ctx, f.staff, "stale-copy", input); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	f.count(2, "SELECT COUNT(*) FROM proxy_nodes")
	input.GroupID = ""
	input.GroupRevision = 0
	ep, err = f.svc.CreateEndpoint(f.ctx, f.staff, "copy", input)
	if err != nil {
		t.Fatal(err)
	}
	f.count(0, "SELECT COUNT(*) FROM proxy_group_members WHERE endpoint_id=UNHEX(?)", ep.ID)
}

func TestNodeMoveMinimumRequiresIndependentAuthorizedMachines(t *testing.T) {
	f := newProvisionFixture(t)
	n := newTestNode(t, f)
	second, err := f.svc.CreateEndpoint(f.ctx, f.staff, "second", CreateEndpointInput{ServiceID: n.ServiceID, MachineID: f.machine, ListenPort: 18444, Host: "127.0.0.2", Port: 444})
	if err != nil {
		t.Fatal(err)
	}
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "group", CreateGroupInput{Name: "test", Region: "a", EndpointIDs: []string{n.EndpointID, second.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "right", GrantRightInput{GroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.staff, f.machine, "initial", ReleaseInput{}); err != nil {
		t.Fatal(err)
	}
	verifyTestNode(t, f, f.machine)
	f.exec("UPDATE proxy_services SET min_ready=2 WHERE id=UNHEX(?)", n.ServiceID)
	destination := testOpaqueHex(t)
	check := func(machine string, want error) {
		t.Helper()
		tx, err := begin(f.ctx, f.db, true)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		locked, err := lockNode(f.ctx, tx, n.ID, n.Revision)
		if err != nil {
			t.Fatal(err)
		}
		if err = checkNodeMinimum(f.ctx, tx, locked, machine); !errors.Is(err, want) {
			t.Fatalf("minimum check: %v want %v", err, want)
		}
	}
	check(destination, nil)
	check(f.machine, ErrConflict)
	f.exec("UPDATE proxy_release_bindings SET valid_until=UTC_TIMESTAMP(6) WHERE endpoint_id=UNHEX(?)", second.ID)
	check(destination, ErrConflict)
	f.exec("UPDATE proxy_release_bindings SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 4 MINUTE WHERE endpoint_id=UNHEX(?)", second.ID)
	f.exec("DELETE FROM proxy_group_members WHERE endpoint_id=UNHEX(?)", second.ID)
	check(destination, ErrConflict)
	f.exec("DELETE FROM proxy_group_members WHERE endpoint_id=UNHEX(?)", n.EndpointID)
	check(destination, nil)
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)", f.machine)
	check(destination, ErrConflict)
}
