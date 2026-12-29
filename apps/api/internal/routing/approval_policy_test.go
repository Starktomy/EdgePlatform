package routing

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func (f *routingFixture) superadmin() string {
	f.t.Helper()
	id := f.staff("superadmin")
	if _, err := f.db.ExecContext(f.ctx, "UPDATE staff_roles SET role_key='superadmin' WHERE identity_id=UNHEX(?)", id); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func TestApprovalPolicyAndDirectRelease(t *testing.T) {
	f := newRoutingFixture(t)
	admin := f.superadmin()
	other, err := New(f.db, f.svc.secret)
	if err != nil {
		t.Fatal(err)
	}
	check := func(required bool, revision uint64) {
		t.Helper()
		for _, actor := range []string{admin, f.author} {
			p, err := other.ApprovalPolicy(f.ctx, actor)
			if err != nil || p.Revision != revision || p.Required != required || p.CanManage != (actor == admin) ||
				p.CanPublishDirectly != (actor == admin || !required) {
				t.Fatalf("policy = %+v, %v", p, err)
			}
		}
	}
	check(true, 1)
	if _, err = other.SetApprovalPolicy(f.ctx, f.author, "deny", 1, false); !errors.Is(err, ErrDenied) {
		t.Fatalf("operator changed policy: %v", err)
	}
	f.authorize("2001:db8:100::/48", 64512)
	create := func(actor, key string) Change {
		t.Helper()
		change, err := f.svc.CreateChange(f.ctx, actor, key, hex.EncodeToString(f.machine), routingConfig(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return change
	}
	publish := func(actor string, c Change, want error) {
		t.Helper()
		_, err := other.PublishRelease(f.ctx, actor, "publish", c.ID, ReleaseInput{Digest: c.Digest})
		if !errors.Is(err, want) {
			t.Fatalf("release: got %v want %v", err, want)
		}
	}
	first := create(f.author, "first")
	publish(f.author, first, ErrConflict)
	for range 2 {
		if _, err = f.svc.SetApprovalPolicy(f.ctx, admin, "disable", 1, false); err != nil {
			t.Fatal(err)
		}
	}
	check(false, 2)
	if _, err := other.SetApprovalPolicy(f.ctx, admin, "old", 1, true); !errors.Is(err, ErrPolicyRevision) {
		t.Fatalf("stale update: %v", err)
	}
	if _, err := other.SetApprovalPolicy(f.ctx, admin, "disable", 2, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("different request with same key: %v", err)
	}
	if _, err := f.svc.SetApprovalPolicy(f.ctx, admin, "enable", 2, true); err != nil {
		t.Fatal(err)
	}
	check(true, 3)
	publish(f.author, first, ErrConflict)
	if _, err := f.svc.SetApprovalPolicy(f.ctx, admin, "disable-again", 3, false); err != nil {
		t.Fatal(err)
	}
	bad := first
	bad.Digest = strings.Repeat("0", 64)
	publish(admin, bad, ErrConflict)
	publish(f.author, bad, ErrConflict)
	publish(f.author, first, nil)
	publish(f.author, first, nil)
	if _, err := f.db.ExecContext(f.ctx, "UPDATE change_sets SET state='committed' WHERE id=UNHEX(?)", first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.SetApprovalPolicy(f.ctx, admin, "strict", 4, true); err != nil {
		t.Fatal(err)
	}
	second := create(admin, "second")
	publish(admin, second, nil)
	var approvals, audits int
	if err := f.db.QueryRowContext(f.ctx, `SELECT (SELECT COUNT(*) FROM change_approvals),COUNT(*) FROM platform_audit
 WHERE action IN ('routing.approval.disable','routing.approval.enable','routing.release.direct','routing.release.superadmin')`).Scan(&approvals, &audits); err != nil || approvals != 0 || audits != 6 {
		t.Fatalf("approvals %d audit %d err %v", approvals, audits, err)
	}
}

func TestAdminCannotPublishInvalidPlanOrUseExpiredRole(t *testing.T) {
	f := newRoutingFixture(t)
	a := f.superadmin()
	f.authorize("2001:db8:100::/48", 64512)
	c, err := f.svc.CreateChange(f.ctx, a, "create", hex.EncodeToString(f.machine), routingConfig(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	publish := func(want error) {
		t.Helper()
		if _, err := f.svc.PublishRelease(f.ctx, a, "release", c.ID, ReleaseInput{Digest: c.Digest}); !errors.Is(err, want) {
			t.Fatalf("got %v want %v", err, want)
		}
	}
	for _, q := range []string{
		"UPDATE change_sets SET state='rejected'",
		"UPDATE change_sets SET state='planned',expires_at=UTC_TIMESTAMP(6)",
		"UPDATE change_sets SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 1 HOUR; DELETE FROM prefix_authorizations",
	} {
		if _, err = f.db.ExecContext(f.ctx, q); err != nil {
			t.Fatal(err)
		}
		publish(ErrConflict)
	}
	if _, err = f.db.ExecContext(f.ctx, "UPDATE staff_roles SET valid_until=UTC_TIMESTAMP(6) WHERE identity_id=UNHEX(?)", a); err != nil {
		t.Fatal(err)
	}
	publish(ErrDenied)
	if _, err = f.svc.SetApprovalPolicy(f.ctx, a, "set", 1, false); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired role: %v", err)
	}
}

func TestConcurrentApprovalPolicyUpdate(t *testing.T) {
	f := newRoutingFixture(t)
	admin := f.superadmin()
	results := make(chan error, 2)
	for _, key := range []string{"first", "second"} {
		go func() {
			_, err := f.svc.SetApprovalPolicy(f.ctx, admin, key, 1, false)
			results <- err
		}()
	}
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrPolicyRevision) || b == nil && errors.Is(a, ErrPolicyRevision)) {
		t.Fatalf("concurrent results: %v %v", a, b)
	}
}
