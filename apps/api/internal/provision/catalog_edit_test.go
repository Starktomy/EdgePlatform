package provision

import (
	"errors"
	"testing"
)

func TestCatalogEditsAndMembershipRefresh(t *testing.T) {
	f := newProvisionFixture(t)
	s, ctx := f.svc, f.ctx
	svc, err := s.CreateService(ctx, f.staff, "svc", CreateServiceInput{Name: "alpha", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t), LinkTransport: "tcp", SecurityMode: "none"})
	if err != nil || svc.Revision != "1" {
		t.Fatal(err)
	}
	name, min := "beta", uint32(2)
	edit := ServiceEdit{Name: &name, MinReady: &min}
	if _, err = s.UpdateService(ctx, f.principal, "bad", svc.ID, 1, edit); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = s.UpdateService(ctx, f.staff, "edit", svc.ID, 1, edit); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.UpdateService(ctx, f.staff, "stale", svc.ID, 1, edit); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	list, err := s.ServicesPage(ctx, f.staff, "", 1)
	if err != nil || len(list) != 1 || list[0].Revision != "2" || list[0].Name != name || list[0].MinReady != min {
		t.Fatal(list, err)
	}
	second := testOpaqueHex(t)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'second','local','enrolled',0,1,'["singbox_v1"]')`, second, testOpaqueHex(t))
	var eps []string
	for i, machine := range []string{f.machine, second} {
		ep, err := s.CreateEndpoint(ctx, f.staff, machine, CreateEndpointInput{ServiceID: svc.ID, Host: "127.0.0.1", Port: uint16(443 + i), MachineID: machine, ListenPort: 18443})
		if err != nil {
			t.Fatal(err)
		}
		eps = append(eps, ep.ID)
	}
	group, err := s.CreateGroup(ctx, f.staff, "create", CreateGroupInput{Name: "g", Region: "a", EndpointIDs: eps[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.GrantRight(ctx, f.staff, f.entitlement, "grant", GrantRightInput{GroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{f.machine, second} {
		f.exec(`INSERT INTO singbox_controls(machine_id,revision,active_revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),5,5,120,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, m)
	}
	input := CreateGroupInput{Name: "new", Region: "b", EndpointIDs: eps[1:]}
	if _, err = s.UpdateGroup(ctx, f.principal, "bad", group.ID, 1, input); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for range 2 {
		if _, err = s.UpdateGroup(ctx, f.staff, "update", group.ID, 1, input); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = s.UpdateGroup(ctx, f.staff, "stale", group.ID, 1, input); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	input.EndpointIDs = []string{eps[0], eps[0]}
	if _, err = s.UpdateGroup(ctx, f.staff, "duplicate", group.ID, 2, input); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	input.EndpointIDs = []string{testOpaqueHex(t)}
	if _, err = s.UpdateGroup(ctx, f.staff, "missing", group.ID, 2, input); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	groups, err := s.GroupsPage(ctx, f.staff, "", 10)
	if err != nil || len(groups) != 1 || groups[0].Revision != "2" || len(groups[0].EndpointIDs) != 1 || groups[0].EndpointIDs[0] != eps[1] {
		t.Fatal(groups, err)
	}
	f.count(2, "SELECT COUNT(*) FROM singbox_controls WHERE revision=6 AND active_revision=5")
	f.count(1, "SELECT COUNT(*) FROM entitlements WHERE id=UNHEX(?) AND revision=3", f.entitlement)
	f.count(2, "SELECT COUNT(*) FROM platform_audit WHERE action IN ('proxy.group.update','proxy.service.update')")
}

func TestEndpointAddressPreservesListener(t *testing.T) {
	f := newProvisionFixture(t)
	s, ctx := f.svc, f.ctx
	svc, err := s.CreateService(ctx, f.staff, "svc", CreateServiceInput{Name: "beta", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t), LinkTransport: "tcp", SecurityMode: "none"})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := s.CreateEndpoint(ctx, f.staff, "ep", CreateEndpointInput{ServiceID: svc.ID, Host: "127.0.0.1", Port: 443, MachineID: f.machine, ListenPort: 18443})
	if err != nil || ep.Revision != "1" {
		t.Fatal(ep, err)
	}
	f.exec("UPDATE proxy_endpoints SET published_revision=7 WHERE id=UNHEX(?)", ep.ID)
	if _, err := s.UpdateEndpointAddress(ctx, f.principal, "role", ep.ID, 1, "::1", 9443); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := s.UpdateEndpointAddress(ctx, f.staff, "public", ep.ID, 1, "cdn.example", 9443); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.UpdateEndpointAddress(ctx, f.staff, "address", ep.ID, 1, "::1", 9443); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.UpdateEndpointAddress(ctx, f.staff, "old", ep.ID, 1, "127.0.0.1", 9443); !errors.Is(err, ErrPrecondition) {
		t.Fatal(err)
	}
	rows, err := s.EndpointsPage(ctx, f.staff, "", 10)
	if err != nil || len(rows) != 1 || rows[0].Revision != "2" || rows[0].Host != "::1" || rows[0].Port != 9443 ||
		rows[0].PublishedRevision != "7" || rows[0].ListenAddress != "127.0.0.1" || rows[0].ListenPort != ep.ListenPort {
		t.Fatal(rows, err)
	}
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='proxy.endpoint.address'")
}
