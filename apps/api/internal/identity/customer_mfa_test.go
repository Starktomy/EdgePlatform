package identity

import (
	"context"
	"errors"
	"testing"
)

func TestCustomerEmailFactorAcrossReplicas(t *testing.T) {
	ctx, db := t.Context(), testDB(t)
	key := randomBytes(32)
	var purpose, code string
	send := func(_ context.Context, _, kind, proof string) error { purpose, code = kind, proof; return nil }
	a, b := New(db, key, send), New(db, key, send)
	const email, password, replacement = "factor@example.test", "synthetic-test-password", "other-test-password"
	challenge, err := a.Challenge(ctx, email)
	check(t, err)
	account, err := b.Register(ctx, email, password, challenge, code)
	check(t, err)
	first, err := a.Login(ctx, customer, email, password)
	check(t, err)
	second, err := b.Login(ctx, customer, email, password)
	check(t, err)
	p, err := b.Authenticate(ctx, customer, first.Token)
	check(t, err)
	q, err := a.Authenticate(ctx, customer, second.Token)
	check(t, err)
	if p.EmailMFA {
		t.Fatal("email login verification enabled by default")
	}
	_, err = b.BeginCustomerMFA(ctx, first.Token, "incorrect-password", "enable")
	denied(t, err)
	id, err := a.BeginCustomerMFA(ctx, first.Token, password, "enable")
	check(t, err)
	if purpose != "customer_mfa_enable" {
		t.Fatal("unexpected enrollment message")
	}
	_, err = b.VerifyCustomer(ctx, id, code)
	denied(t, err)
	denied(t, b.SetCustomerMFA(ctx, second.Token, q.SessionID, "enable", id, code))
	denied(t, b.SetCustomerMFA(ctx, second.Token, p.SessionID, "enable", id, code))
	denied(t, b.SetCustomerMFA(ctx, first.Token, p.SessionID, "disable", id, code))
	check(t, b.SetCustomerMFA(ctx, first.Token, p.SessionID, "enable", id, code))
	denied(t, a.SetCustomerMFA(ctx, first.Token, p.SessionID, "enable", id, code))
	for _, token := range []string{first.Token, second.Token} {
		_, err = a.Authenticate(ctx, customer, token)
		denied(t, err)
	}
	if _, err = db.Exec(`INSERT INTO identity_factors(id,identity_id,kind,material_ref,enrolled_at)
 VALUES(?,UNHEX(?),'email','test',UTC_TIMESTAMP(6))`, randomBytes(16), account); err == nil {
		t.Fatal("allowed duplicate active factor")
	}
	login := func(pass string) LoginResult {
		t.Helper()
		result, err := b.Login(ctx, customer, email, pass)
		check(t, err)
		if result.ChallengeID == "" || result.Token != "" || result.CSRFToken != "" || purpose != customerMFA {
			t.Fatal("password alone issued a session")
		}
		return result
	}
	pending := login(password)
	_, err = a.VerifyStaff(ctx, pending.ChallengeID, code)
	denied(t, err)
	old := code
	reset, err := a.RecoveryChallenge(ctx, email)
	check(t, err)
	_, err = b.deliverNextMail(ctx)
	check(t, err)
	check(t, b.RecoverPassword(ctx, reset, code, replacement))
	_, err = b.VerifyCustomer(ctx, pending.ChallengeID, old)
	denied(t, err)

	pending = login(replacement)
	type outcome struct {
		result LoginResult
		err    error
	}
	results := make(chan outcome, 2)
	for _, api := range []*Service{a, b} {
		go func() {
			result, err := api.VerifyCustomer(ctx, pending.ChallengeID, code)
			results <- outcome{result, err}
		}()
	}
	one, two := <-results, <-results
	if one.err != nil {
		one, two = two, one
	}
	check(t, one.err)
	if !errors.Is(two.err, ErrDenied) {
		t.Fatal("replayed login factor")
	}
	active := one.result.Token
	principal, err := b.Authenticate(ctx, customer, active)
	check(t, err)
	if !principal.EmailMFA {
		t.Fatal("reset removed login factor")
	}
	pending = login(replacement)
	old = code
	id, err = b.BeginCustomerMFA(ctx, active, replacement, "disable")
	check(t, err)
	if purpose != "customer_mfa_disable" {
		t.Fatal("unexpected disable message")
	}
	check(t, a.SetCustomerMFA(ctx, active, principal.SessionID, "disable", id, code))
	_, err = b.VerifyCustomer(ctx, pending.ChallengeID, old)
	denied(t, err)
	_, err = b.Authenticate(ctx, customer, active)
	denied(t, err)
	loginResult, err := b.Login(ctx, customer, email, replacement)
	check(t, err)
	if loginResult.Token == "" {
		t.Fatal("verified disable did not restore single step login")
	}
}
