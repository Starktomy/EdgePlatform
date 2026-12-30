package identity

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
)

func TestCustomerSecurityAcrossReplicas(t *testing.T) {
	db, ctx := testDB(t), t.Context()
	key := randomBytes(32)
	type mail struct{ purpose, code string }
	messages := make(chan mail, 16)
	send := func(_ context.Context, _ string, purpose, code string) error {
		messages <- mail{purpose, code}
		return nil
	}
	a, b := New(db, key, send), New(db, key, send)
	const email, first, second, third = "client@example.test", "initial-test-credential", "replacement-test-credential", "final-test-credential"
	id, err := a.Challenge(ctx, email)
	check(t, err)
	registrationCode := (<-messages).code
	actor, err := b.Register(ctx, email, first, id, registrationCode)
	check(t, err)
	check(t, a.ProvisionStaff(ctx, email, first, "finance", true))
	admin, err := a.Login(ctx, staff, email, first)
	check(t, err)
	adminCode := (<-messages).code
	denied(t, b.RecoverPassword(ctx, admin.ChallengeID, adminCode, third))
	staffSession, err := b.VerifyStaff(ctx, admin.ChallengeID, adminCode)
	check(t, err)
	denied(t, b.ChangePassword(ctx, staffSession.Token, first, third))

	login := func(s *Service, password string) LoginResult {
		t.Helper()
		result, err := s.Login(ctx, customer, email, password)
		check(t, err)
		return result
	}
	one, two := login(a, first), login(b, first)
	profile, err := b.Authenticate(ctx, customer, two.Token)
	check(t, err)
	sessions, err := a.CustomerSessions(ctx, actor, "", 1)
	check(t, err)
	if len(sessions) != 2 {
		t.Fatal("did not retrieve a page and one lookahead")
	}
	tail, err := b.CustomerSessions(ctx, actor, sessions[0].ID, 1)
	check(t, err)
	if len(tail) != 1 || tail[0].ID != sessions[1].ID {
		t.Fatal("session pagination lost a record")
	}
	check(t, b.RevokeCustomerSession(ctx, hex.EncodeToString(randomBytes(16)), profile.SessionID))
	_, err = a.Authenticate(ctx, customer, two.Token)
	check(t, err)
	check(t, a.RevokeCustomerSession(ctx, actor, profile.SessionID))
	_, err = b.Authenticate(ctx, customer, two.Token)
	denied(t, err)
	denied(t, b.ChangePassword(ctx, one.Token, "wrong-current-password", second))

	unknown, err := b.RecoveryChallenge(ctx, "unused@example.test")
	check(t, err)
	if len(unknown) != 32 {
		t.Fatal("unknown address response differs")
	}
	denied(t, a.RecoverPassword(ctx, unknown, "123456", third))
	found, err := a.deliverNextMail(ctx)
	check(t, err)
	if found || len(messages) != 0 {
		t.Fatal("queued a message for a nonexistent account")
	}
	reset, err := b.RecoveryChallenge(ctx, email)
	check(t, err)
	if len(messages) != 0 {
		t.Fatal("SMTP delivery blocked the anonymous request")
	}
	// Pin a reservation for this minute even if the clock ticked during setup.
	_, err = db.Exec("UPDATE customer_security_mail SET recovery_minute=UNIX_TIMESTAMP() DIV 60 WHERE id=UNHEX(?)", reset)
	check(t, err)
	if _, err := a.RecoveryChallenge(ctx, " CLIENT@example.test "); !errors.Is(err, ErrThrottled) {
		t.Fatalf("per-address cooldown not shared by replicas: %v", err)
	}
	results := make(chan error, 2)
	for _, replica := range []*Service{a, b} {
		go func() { _, err := replica.deliverNextMail(ctx); results <- err }()
	}
	check(t, <-results)
	check(t, <-results)
	if len(messages) != 1 {
		t.Fatal("replicas did not claim the same message exactly once")
	}
	msg := <-messages
	if msg.purpose != recovery || len(msg.code) != 6 {
		t.Fatal("invalid recovery mail")
	}
	_, err = a.VerifyStaff(ctx, reset, msg.code)
	denied(t, err)
	denied(t, b.RecoverPassword(ctx, reset, "wrong", third))
	for _, replica := range []*Service{a, b} {
		go func() { results <- replica.RecoverPassword(ctx, reset, msg.code, second) }()
	}
	left, right := <-results, <-results
	if left != nil {
		left, right = right, left
	}
	check(t, left)
	denied(t, right)
	_, err = a.Authenticate(ctx, customer, one.Token)
	denied(t, err)
	_, err = b.Login(ctx, customer, email, first)
	denied(t, err)
	_, err = a.Authenticate(ctx, staff, staffSession.Token)
	check(t, err)
	found, err = b.deliverNextMail(ctx)
	check(t, err)
	if !found || <-messages != (mail{"password_changed", ""}) {
		t.Fatal("missing credential-free password alert")
	}

	_, err = db.Exec("UPDATE customer_security_mail SET recovery_minute=recovery_minute-10 WHERE id=UNHEX(?)", reset)
	check(t, err)
	stale, err := b.RecoveryChallenge(ctx, email)
	check(t, err)
	_, err = a.deliverNextMail(ctx)
	check(t, err)
	staleCode := (<-messages).code
	active, another := login(a, second), login(b, second)
	check(t, a.ChangePassword(ctx, active.Token, second, third))
	denied(t, b.RecoverPassword(ctx, stale, staleCode, first))
	for _, token := range []string{active.Token, another.Token} {
		_, err = b.Authenticate(ctx, customer, token)
		denied(t, err)
	}
	login(b, third)
}

func TestRecoveryMailRetryAndExpiry(t *testing.T) {
	db, ctx := testDB(t), t.Context()
	var code, latest string
	const address = "retry@example.test"
	service := New(db, randomBytes(32), func(_ context.Context, _ string, purpose, value string) error {
		latest = value
		if purpose == recovery && code == "" {
			code = value
			return errors.New("private relay detail")
		}
		return nil
	})
	id, err := service.Challenge(ctx, address)
	check(t, err)
	_, err = service.Register(ctx, address, "synthetic-password", id, latest)
	check(t, err)
	reset, err := service.RecoveryChallenge(ctx, address)
	check(t, err)
	if _, err = service.deliverNextMail(ctx); err == nil || err.Error() == "private relay detail" {
		t.Fatal("failed to suppress private relay errors")
	}
	_, err = db.Exec("UPDATE customer_security_mail SET next_try=UTC_TIMESTAMP(6)")
	check(t, err)
	found, err := service.deliverNextMail(ctx)
	check(t, err)
	if !found || latest != code || len(code) != 6 {
		t.Fatal("retry changed the originally issued code")
	}
	_, err = db.Exec("UPDATE auth_challenges SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", reset)
	check(t, err)
	denied(t, service.RecoverPassword(ctx, reset, code, "new-synthetic-password"))
}
