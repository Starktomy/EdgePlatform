package identity

import (
	"context"
	"errors"
	"testing"
)

func TestStaffPasswordAndEmailEnrollment(t *testing.T) {
	ctx, db := t.Context(), testDB(t)
	const initial, password, target = "admin-1234@edge.invalid", "staff-test-credential", "owner@example.test"
	var address, purpose, code string
	key := randomBytes(32)
	a := New(db, key, nil)
	b := New(db, key, func(_ context.Context, to, kind, proof string) error {
		address, purpose, code = to, kind, proof
		return nil
	})
	check(t, a.CreateSuperadmin(ctx, initial, password))
	login, err := a.Login(ctx, staff, initial, password)
	check(t, err)
	principal, err := b.Authenticate(ctx, staff, login.Token)
	check(t, err)
	if principal.EmailMFA || login.ChallengeID != "" || len(principal.Roles) != 1 || principal.Roles[0] != "superadmin" {
		t.Fatal("expected a password-only superadmin")
	}
	other, err := b.Login(ctx, staff, initial, password)
	check(t, err)
	_, err = b.BeginMFA(ctx, customer, login.Token, password, "enable", "")
	denied(t, err)
	_, err = b.BeginMFA(ctx, staff, login.Token, password, "enable", "")
	if !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted an undeliverable reserved address")
	}
	challenge, err := b.BeginMFA(ctx, staff, login.Token, password, "enable", target)
	check(t, err)
	if address != target || purpose != "staff_mfa_enable" {
		t.Fatal("incorrect enrollment destination")
	}
	_, err = a.VerifyStaff(ctx, challenge, code)
	denied(t, err)
	denied(t, a.SetMFA(ctx, staff, other.Token, principal.SessionID, "enable", challenge, code, target))
	denied(t, a.SetMFA(ctx, staff, login.Token, principal.SessionID, "enable", challenge, code, "wrong@example.test"))
	check(t, a.SetMFA(ctx, staff, login.Token, principal.SessionID, "enable", challenge, code, target))
	denied(t, a.SetMFA(ctx, staff, login.Token, principal.SessionID, "enable", challenge, code, target))
	for _, token := range []string{login.Token, other.Token} {
		_, err = a.Authenticate(ctx, staff, token)
		denied(t, err)
	}
	_, err = a.Login(ctx, staff, initial, password)
	denied(t, err)
	if _, err = a.Login(ctx, staff, target, password); err == nil {
		t.Fatal("missing mail sender bypassed the factor")
	}
	pending, err := b.Login(ctx, staff, target, password)
	check(t, err)
	if pending.Token != "" || pending.ChallengeID == "" || purpose != staffMFA {
		t.Fatal("missing second factor")
	}
	active, err := a.VerifyStaff(ctx, pending.ChallengeID, code)
	check(t, err)
	p, err := a.Authenticate(ctx, staff, active.Token)
	check(t, err)
	if !p.EmailMFA || p.Email != target || p.ID != principal.ID {
		t.Fatal("verified login was not retained")
	}
	_, err = b.BeginMFA(ctx, staff, active.Token, password, "disable", "other@example.test")
	if !errors.Is(err, ErrInvalid) {
		t.Fatal("redirected a disable proof")
	}
	disable, err := b.BeginMFA(ctx, staff, active.Token, password, "disable", "")
	check(t, err)
	check(t, a.SetMFA(ctx, staff, active.Token, p.SessionID, "disable", disable, code, ""))
	plain, err := a.Login(ctx, staff, target, password)
	check(t, err)
	check(t, a.ChangeAccountPassword(ctx, staff, plain.Token, password, "another-test-password"))
	_, err = b.Authenticate(ctx, staff, plain.Token)
	denied(t, err)
	_, err = b.Login(ctx, staff, target, password)
	denied(t, err)
	_, err = a.Login(ctx, staff, target, "another-test-password")
	check(t, err)
}
