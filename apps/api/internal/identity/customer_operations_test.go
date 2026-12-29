package identity

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCustomerOperations(t *testing.T) {
	db, ctx := testDB(t), t.Context()
	var code string
	key := randomBytes(32)
	send := func(_ context.Context, _, _, value string) error { code = value; return nil }
	a, b := New(db, key, send), New(db, key, send)
	const password = "synthetic-staff-password"
	const email = "account@example.test"
	id, err := a.Challenge(ctx, email)
	check(t, err)
	target, err := a.Register(ctx, email, password, id, code)
	check(t, err)
	check(t, a.CreateCustomerOperator(ctx, email, password))
	check(t, a.CreateSupportOperator(ctx, "support@example.test", password))
	var employee, support string
	for address, out := range map[string]*string{email: &employee, "support@example.test": &support} {
		check(t, db.QueryRow("SELECT LOWER(HEX(id)) FROM identities WHERE email_key=? AND audience='staff'", address).Scan(out))
	}
	result, err := a.Login(ctx, customer, email, password)
	check(t, err)
	assertErr := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	list, err := a.Customers(ctx, employee, " ACCOUNT@example.test ", "", 5)
	check(t, err)
	if len(list) != 1 || list[0].ID != target || list[0].ActiveSessions != 1 || list[0].Revision != 1 {
		t.Fatal("unexpected directory contents")
	}
	_, err = b.CustomerDetail(ctx, employee, support)
	assertErr(err, ErrCustomerMissing)
	_, err = b.Customers(ctx, support, "", "", 2)
	assertErr(err, ErrCustomerForbidden)
	name, locale := "演示客户", "en"
	patch := AccountChange{Action: "profile", Profile: ProfilePatch{Name: &name, Locale: &locale}, Revision: 1}
	check(t, a.UpdateCustomer(ctx, target, target, "p", patch))
	check(t, b.UpdateCustomer(ctx, target, target, "p", patch))
	assertErr(b.UpdateCustomer(ctx, employee, target, "new", patch), ErrStaleProfile)
	profile, err := b.Authenticate(ctx, customer, result.Token)
	check(t, err)
	if profile.Name != name || profile.Locale != locale || profile.ProfileVersion != 2 {
		t.Fatal("did not load changed profile")
	}

	reset, err := a.RecoveryChallenge(ctx, email)
	check(t, err)
	_, err = a.deliverNextMail(ctx)
	check(t, err)
	until := time.Now().UTC().Add(time.Hour)
	hold := AccountChange{Action: "suspend", Reason: "customer request", Until: &until, Revision: 2}
	for _, actor := range []string{target, support} {
		assertErr(a.UpdateCustomer(ctx, actor, target, "hold", hold), ErrCustomerForbidden)
	}
	results := make(chan error, 2)
	for _, api := range []*Service{a, b} {
		go func() { results <- api.UpdateCustomer(ctx, employee, target, "hold", hold) }()
	}
	check(t, <-results)
	check(t, <-results)
	hold.Reason = "different reason"
	assertErr(b.UpdateCustomer(ctx, employee, target, "hold", hold), ErrConflict)
	item, err := b.CustomerDetail(ctx, employee, target)
	check(t, err)
	if item.State != "suspended" || item.ActiveSessions != 0 || item.SuspendedUntil == nil || item.Revision != 3 ||
		len(item.RecentActions) != 2 || item.RecentActions[0].Actor != employee {
		t.Fatal("inconsistent suspension or replayed event")
	}
	_, err = b.Login(ctx, customer, email, password)
	denied(t, err)
	check(t, b.UpdateCustomer(ctx, employee, target, "logout", AccountChange{Action: "revoke_sessions", Reason: "sign out", Revision: 3}))
	check(t, b.expireSuspensions(ctx))
	item, err = b.CustomerDetail(ctx, employee, target)
	check(t, err)
	if item.State != "suspended" || item.SuspendedUntil == nil {
		t.Fatal("logout shortened a suspension")
	}
	_, err = db.Exec("UPDATE identities SET suspended_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE id=UNHEX(?)", target)
	check(t, err)
	for _, api := range []*Service{a, b} {
		go func() { results <- api.expireSuspensions(ctx) }()
	}
	check(t, <-results)
	check(t, <-results)
	item, err = a.CustomerDetail(ctx, employee, target)
	check(t, err)
	if item.State != "active" || item.SuspendedUntil != nil || item.Revision != 5 {
		t.Fatal("expired suspension did not resume exactly once")
	}
	_, err = b.Authenticate(ctx, customer, result.Token)
	denied(t, err)
	denied(t, b.RecoverPassword(ctx, reset, code, "another-password-for-test"))
	hold.Until = nil
	hold.Revision = 5
	check(t, b.UpdateCustomer(ctx, employee, target, "permanent", hold))
	restore := AccountChange{Action: "resume", Reason: "verified", Revision: 6}
	check(t, a.UpdateCustomer(ctx, employee, target, "restore", restore))
	_, err = db.Exec("UPDATE staff_roles SET valid_until=UTC_TIMESTAMP(6) WHERE identity_id=UNHEX(?)", employee)
	check(t, err)
	assertErr(b.UpdateCustomer(ctx, employee, target, "restore", restore), ErrCustomerForbidden)
	_, err = b.Login(ctx, customer, email, password)
	check(t, err)
}
