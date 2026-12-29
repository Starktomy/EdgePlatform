package identity

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

func TestAddressBudgetsAcrossReplicas(t *testing.T) {
	db, ctx, key := testDB(t), t.Context(), randomBytes(32)
	var sent atomic.Int32
	send := func(context.Context, string, string, string) error { sent.Add(1); return nil }
	a, b := New(db, key, send), New(db, key, send)
	const email = "budget@example.test"
	done := make(chan error, 12)
	for i := range cap(done) {
		go func() {
			var err error
			if i%2 == 0 {
				_, err = a.Challenge(ctx, email)
			} else {
				_, err = b.Challenge(ctx, " Budget@EXAMPLE.TEST ")
			}
			done <- err
		}()
	}
	var allowed int
	for range cap(done) {
		if err := <-done; err == nil {
			allowed++
		} else if !errors.Is(err, ErrThrottled) {
			t.Fatal(err)
		}
	}
	if allowed != 4 || sent.Load() != 4 {
		t.Fatalf("allowed %d, sent %d", allowed, sent.Load())
	}
	_, err := db.Exec("UPDATE auth_request_budgets SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	check(t, err)
	_, err = b.Challenge(ctx, email)
	check(t, err)
	for range 10 {
		check(t, a.reserve(ctx, "login/customer", email, 10))
	}
	_, err = b.Login(ctx, customer, email, "synthetic-password")
	if !errors.Is(err, ErrThrottled) {
		t.Fatalf("unknown user bypassed shared limit: %v", err)
	}
	check(t, b.reserve(ctx, "login/staff", email, 10))
	check(t, b.reserve(ctx, "login/customer", "different@example.test", 10))
}
