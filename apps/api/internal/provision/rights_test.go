package provision

import (
	"errors"
	"testing"
)

func TestGroupGrantDirectoryAndWithdrawal(t *testing.T) {
	f := newProvisionFixture(t)
	ctx, s := f.ctx, f.svc
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	svc, err := s.CreateService(ctx, f.staff, "svc", CreateServiceInput{
		Name: "test", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "none",
	})
	check(err)
	ep, err := s.CreateEndpoint(ctx, f.staff, "ep", CreateEndpointInput{
		ServiceID: svc.ID, Host: "127.0.0.1", Port: 443, MachineID: f.machine, ListenPort: 18443,
	})
	check(err)
	group, err := s.CreateGroup(ctx, f.staff, "group", CreateGroupInput{
		Name: "test", Region: "local", EndpointIDs: []string{ep.ID},
	})
	check(err)
	if _, err = s.SubscriptionGrants(ctx, f.principal, "", "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("non-staff directory access: %v", err)
	}
	if _, err = s.SubscriptionGrants(ctx, f.staff, "abc", "", 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad filter: %v", err)
	}
	for _, search := range []string{"", f.entitlement, f.project} {
		grants, err := s.SubscriptionGrants(ctx, f.staff, search, "", 1)
		check(err)
		if len(grants) != 1 || grants[0].ID != f.entitlement || grants[0].Product != "proxy" || grants[0].ProjectID != f.project {
			t.Fatal("unexpected grant directory")
		}
	}
	checkList := func(id string) {
		t.Helper()
		rows, err := s.GroupRights(ctx, f.staff, f.entitlement, "", 25)
		check(err)
		if id == "" && len(rows) != 0 || id != "" && (len(rows) != 1 || rows[0].ID != id || rows[0].GroupID != group.ID) {
			t.Fatal("unexpected active rights")
		}
	}
	add := func(key string) string {
		t.Helper()
		right, err := s.GrantRight(ctx, f.staff, f.entitlement, key, GrantRightInput{GroupID: group.ID})
		check(err)
		return right.ID
	}
	first := add("first")
	checkList(first)
	if _, err = s.GrantRight(ctx, f.staff, f.entitlement, "duplicate", GrantRightInput{GroupID: group.ID}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate grant: %v", err)
	}
	f.exec("UPDATE proxy_group_rights SET valid_until=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", first)
	checkList("")
	second := add("second")
	checkList(second)
	for _, tc := range []struct {
		actor, ent, right string
		want              error
	}{
		{f.staff, f.entitlement, first, ErrNotFound},
		{f.staff, testOpaqueHex(t), second, ErrNotFound},
		{f.principal, f.entitlement, second, ErrDenied},
	} {
		if _, err = s.RevokeRight(ctx, tc.actor, "bad", tc.ent, tc.right); !errors.Is(err, tc.want) {
			t.Fatalf("unexpected withdrawal result: %v", err)
		}
	}
	f.exec(`INSERT INTO singbox_controls(machine_id,revision,active_revision,ttl_seconds,created_at,updated_at)
 VALUES(UNHEX(?),5,5,120,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, f.machine)
	withdraw := func() {
		t.Helper()
		_, err := s.RevokeRight(ctx, f.staff, "remove", f.entitlement, second)
		check(err)
	}
	withdraw()
	checkList("")
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=6 AND active_revision=5")
	next := add("replacement")
	withdraw()
	checkList(next)
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE revision=7 AND active_revision=5")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='proxy.entitlement.revoke'")
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)")
	grants, err := s.SubscriptionGrants(ctx, f.staff, "", "", 1)
	check(err)
	if len(grants) != 0 {
		t.Fatal("expired contract still listed")
	}
	checkList("")
}
