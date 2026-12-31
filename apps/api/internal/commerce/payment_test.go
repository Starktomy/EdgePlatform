package commerce

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

func TestPaymentAmount(t *testing.T) {
	for _, v := range []string{"", " 1", "1 ", "0", "-1", "01", "+1", "1.0", "1e5", "9223372036854775808"} {
		if _, err := paymentAmount(v); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q", v)
		}
	}
	if n, err := paymentAmount("9223372036854775807"); n != math.MaxInt64 || err != nil {
		t.Errorf("max amount %d %v", n, err)
	}
}

func TestPaymentSandbox(t *testing.T) {
	db := isolatedDB(t)
	db.SetMaxOpenConns(10)
	requestID := newID()
	ctx, cancel := context.WithTimeout(WithRequestID(t.Context(), requestID), 45*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	run := func(q string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, q, args...)
		must(err)
	}
	check := func(want int, q string, args ...any) {
		t.Helper()
		var got int
		must(db.QueryRowContext(ctx, q, args...).Scan(&got))
		if got != want {
			t.Fatalf("got %d want %d for %s", got, want, q)
		}
	}
	s := New(db)
	must(s.SeedCatalog(ctx))
	plans, err := s.CatalogPage(ctx, "", "", 100)
	must(err)
	org, project := newID(), newID()
	run("INSERT INTO organizations(id,name) VALUES (UNHEX(?),'sandbox')", org)
	run("INSERT INTO projects(id,org_id,name) VALUES (UNHEX(?),UNHEX(?),'default')", project, org)
	member := func(role string) string {
		id := newID()
		run("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES (UNHEX(?),'customer',?,1)", id, id+"@example.test")
		run("INSERT INTO memberships(org_id,user_id,role_key) VALUES (UNHEX(?),UNHEX(?),?)", org, id, role)
		return id
	}
	user, finance, viewer := member("owner"), member("finance"), member("viewer")
	newOrder := func() string {
		t.Helper()
		q, err := s.Quote(ctx, user, org, newID(), QuoteInput{Currency: "CNY", ProjectID: project,
			Items: []QuoteItem{{PriceID: plans[0].Prices[0].ID, Quantity: 1}}})
		must(err)
		id, err := s.Place(ctx, user, org, newID(), q.ID)
		must(err)
		return id
	}
	order, other := newOrder(), newOrder()
	methods, err := s.PaymentMethods(ctx, user, org)
	must(err)
	if len(methods) != 0 {
		t.Fatal("sandbox enabled without opt-in")
	}
	must(s.SeedSandbox(ctx))
	must(s.SeedSandbox(ctx))
	methods, err = s.PaymentMethods(ctx, user, org)
	must(err)
	if len(methods) != 1 || methods[0].Name != "本地模拟支付" || !validID(methods[0].ID) {
		t.Fatalf("methods %+v", methods)
	}
	method := methods[0].ID
	if _, err := s.PaymentMethods(ctx, viewer, org); !errors.Is(err, ErrDenied) {
		t.Errorf("viewer methods %v", err)
	}
	if _, err := s.StartCheckout(ctx, viewer, org, order, method, "key"); !errors.Is(err, ErrDenied) {
		t.Errorf("viewer checkout %v", err)
	}
	anotherOrg := newID()
	run("INSERT INTO organizations(id,name) VALUES (UNHEX(?),'other')", anotherOrg)
	run("INSERT INTO memberships(org_id,user_id,role_key) VALUES (UNHEX(?),UNHEX(?),'owner')", anotherOrg, user)
	if _, err := s.StartCheckout(ctx, user, anotherOrg, order, method, "key"); !errors.Is(err, ErrNotFound) {
		t.Errorf("different tenant order %v", err)
	}
	if _, err := s.StartCheckout(ctx, user, org, order, newID(), "key"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bad merchant %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	parallel := func(f func(int)) {
		for i := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				f(i)
			}()
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
	}
	var attempts [workers]Attempt
	parallel(func(i int) {
		key := "key"
		if i%4 >= 2 {
			key = newID()
		}
		a, err := s.StartCheckout(ctx, []string{user, finance}[i%2], org, order, method, key)
		if err != nil {
			t.Errorf("start %v", err)
		}
		attempts[i] = a
	})
	a := attempts[0]
	for _, item := range attempts {
		if a != item || a.OrderID != order || a.State != "pending" || a.MethodID != method || a.AmountMinor != "2900" || a.Currency != "CNY" {
			t.Fatalf("unexpected attempts %+v", attempts)
		}
	}
	check(1, "SELECT COUNT(*) FROM payment_attempts WHERE state='pending' AND TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),expires_at) BETWEEN 870 AND 900")
	if _, err := s.StartCheckout(ctx, user, org, other, method, "key"); !errors.Is(err, ErrConflict) {
		t.Errorf("reused checkout key %v", err)
	}
	makeEvent := func(a Attempt) PaymentEvent {
		return PaymentEvent{MethodID: a.MethodID, OrderID: a.OrderID, AttemptID: a.ID,
			Currency: a.Currency, AmountMinor: a.AmountMinor, EventID: newID(), TransactionID: newID()}
	}
	event := makeEvent(a)
	for _, change := range []func(*PaymentEvent){
		func(e *PaymentEvent) { e.AmountMinor = "2901" }, func(e *PaymentEvent) { e.Currency = "USD" },
		func(e *PaymentEvent) { e.AttemptID = newID() }, func(e *PaymentEvent) { e.OrderID = other },
		func(e *PaymentEvent) { e.MethodID = newID() }, func(e *PaymentEvent) { e.EventID = "x" },
		func(e *PaymentEvent) { e.TransactionID = "bad" },
	} {
		modified := event
		change(&modified)
		if _, err := s.BookSandbox(ctx, modified); err == nil {
			t.Errorf("accepted invalid callback %+v", modified)
		}
	}
	run("UPDATE orders SET amount_minor=2901 WHERE id=UNHEX(?)", order)
	modified := event
	modified.AmountMinor = "2901"
	if _, err := s.BookSandbox(ctx, modified); !errors.Is(err, ErrConflict) {
		t.Errorf("mutated checkout total %v", err)
	}
	run("UPDATE orders SET amount_minor=2900 WHERE id=UNHEX(?)", order)

	// A final outbox collision rolls back the complete receipt and all states.
	run(`INSERT INTO event_outbox(event_id,destination,aggregate_id,seq,event_type,payload_ref,due_at)
 VALUES(UNHEX(?),'fulfillment',UNHEX(?),1,'conflict','test',UTC_TIMESTAMP(6))`, newID(), order)
	if _, err := s.BookSandbox(ctx, event); err == nil {
		t.Fatal("outbox failure ignored")
	}
	for _, tbl := range []string{"payment_events", "payments", "ledger_accounts", "journal_entries", "postings"} {
		check(0, "SELECT COUNT(*) FROM "+tbl)
	}
	check(0, "SELECT COUNT(*) FROM platform_audit WHERE action='payment.booked'")
	check(1, "SELECT COUNT(*) FROM payment_attempts WHERE state='pending'")
	check(2, "SELECT COUNT(*) FROM orders WHERE state='pending'")
	run("DELETE FROM event_outbox WHERE event_type='conflict'")

	var ids [workers]string
	parallel(func(i int) {
		input := event
		if i%2 != 0 {
			input.EventID = newID()
		}
		id, err := s.BookSandbox(ctx, input)
		if err != nil {
			t.Errorf("booking %v", err)
		}
		ids[i] = id
	})
	payment := ids[0]
	for _, id := range ids {
		if id != payment || !validID(id) {
			t.Fatalf("payment IDs %v", ids)
		}
	}
	check(1+workers/2, "SELECT COUNT(*) FROM payment_events")
	check(1, "SELECT COUNT(*) FROM payments WHERE id=UNHEX(?) AND state='booked'", payment)
	check(1, "SELECT COUNT(*) FROM payment_attempts WHERE id=UNHEX(?) AND state='succeeded'", a.ID)
	check(1, "SELECT COUNT(*) FROM orders WHERE id=UNHEX(?) AND state='paid'", order)
	check(1, "SELECT COUNT(*) FROM journal_entries WHERE reason='payment.booked' AND source_key=?", payment)
	check(2, "SELECT COUNT(*) FROM postings WHERE org_id=UNHEX(?) AND currency='CNY'", org)
	check(0, "SELECT SUM(amount_minor) FROM postings")
	check(2900, "SELECT amount_minor FROM postings p JOIN ledger_accounts a ON a.id=p.account_id WHERE a.account_key='sandbox_clearing'")
	check(-2900, "SELECT amount_minor FROM postings p JOIN ledger_accounts a ON a.id=p.account_id WHERE a.account_key='deferred_revenue'")
	check(1, "SELECT COUNT(*) FROM platform_audit WHERE request_id=UNHEX(?) AND action='payment.booked' AND resource_id=UNHEX(?)", requestID, payment)
	check(1, `SELECT COUNT(*) FROM event_outbox WHERE destination='fulfillment' AND aggregate_id=UNHEX(?)
 AND seq=1 AND event_type='order.paid' AND payload_ref=?`, order, payment)
	run("UPDATE payment_attempts SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", a.ID)
	run("UPDATE orders SET state='fulfilling' WHERE id=UNHEX(?)", order)
	if replay, err := s.StartCheckout(ctx, user, org, order, method, "key"); err != nil || replay.ID != a.ID || replay.State != "succeeded" {
		t.Fatalf("checkout retry after payment %+v %v", replay, err)
	}
	if _, err := s.StartCheckout(ctx, user, org, order, method, "new-key"); !errors.Is(err, ErrConflict) {
		t.Errorf("restart paid order %v", err)
	}
	if id, err := s.BookSandbox(ctx, event); err != nil || id != payment {
		t.Fatalf("delayed replay %s %v", id, err)
	}
	modified = event
	modified.TransactionID = newID()
	if _, err := s.BookSandbox(ctx, modified); !errors.Is(err, ErrConflict) {
		t.Errorf("event with new transaction %v", err)
	}
	modified.EventID = newID()
	if _, err := s.BookSandbox(ctx, modified); !errors.Is(err, ErrConflict) {
		t.Errorf("second payment %v", err)
	}
	b, err := s.StartCheckout(ctx, user, org, other, method, "other")
	must(err)
	run("UPDATE payment_attempts SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", b.ID)
	if _, err := s.BookSandbox(ctx, makeEvent(b)); !errors.Is(err, ErrExpired) {
		t.Errorf("late callback %v", err)
	}
	if _, err := s.StartCheckout(ctx, user, org, other, method, "other"); !errors.Is(err, ErrExpired) {
		t.Errorf("expired key %v", err)
	}
	next, err := s.StartCheckout(ctx, user, org, other, method, "other-new")
	must(err)
	if next.ID == b.ID {
		t.Fatal("expired attempt reused")
	}
	check(1, "SELECT COUNT(*) FROM payment_attempts WHERE state='failed' AND id=UNHEX(?)", b.ID)
	conflict := makeEvent(next)
	conflict.TransactionID = event.TransactionID
	if _, err := s.BookSandbox(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Errorf("transaction reused on other order %v", err)
	}
	conflict.EventID, conflict.TransactionID = event.EventID, newID()
	if _, err := s.BookSandbox(ctx, conflict); !errors.Is(err, ErrConflict) {
		t.Errorf("event reused on other order %v", err)
	}
	check(1+workers/2, "SELECT COUNT(*) FROM payment_events")
	check(1, "SELECT COUNT(*) FROM journal_entries")
	check(1, "SELECT COUNT(*) FROM payments")

	// Different orders race on a single merchant transaction. Only one wins.
	var events [workers]PaymentEvent
	events[0] = makeEvent(next)
	for i := 1; i < workers; i++ {
		attempt, err := s.StartCheckout(ctx, user, org, newOrder(), method, newID())
		must(err)
		events[i] = makeEvent(attempt)
		events[i].TransactionID = events[0].TransactionID
	}
	parallel(func(i int) {
		_, err := s.BookSandbox(ctx, events[i])
		if err != nil && !errors.Is(err, ErrConflict) {
			t.Errorf("transaction race %v", err)
		}
	})
	check(2, "SELECT COUNT(*) FROM payments")
	check(2, "SELECT COUNT(*) FROM journal_entries")
	check(2, "SELECT COUNT(*) FROM ledger_accounts WHERE revision=2")
	check(2+workers/2, "SELECT COUNT(*) FROM payment_events")

	// Race different transactions on a shared event ID. The already-paid
	// order cannot absorb the event, even if its callback arrives first.
	shared := newID()
	parallel(func(i int) {
		modified := events[i]
		modified.EventID, modified.TransactionID = shared, newID()
		if _, err := s.BookSandbox(ctx, modified); err != nil && !errors.Is(err, ErrConflict) {
			t.Errorf("event race %v", err)
		}
	})
	check(3, "SELECT COUNT(*) FROM payments")
	check(3, "SELECT COUNT(*) FROM journal_entries")
	check(3+workers/2, "SELECT COUNT(*) FROM payment_events")

	// Distinct transactions for the same tenant share, but never overwrite,
	// both ledger accounts.
	parallel(func(i int) {
		modified := events[i]
		modified.EventID, modified.TransactionID = newID(), newID()
		_, err := s.BookSandbox(ctx, modified)
		if err != nil && !errors.Is(err, ErrConflict) {
			t.Errorf("ledger race %v", err)
		}
	})
	check(workers+1, "SELECT COUNT(*) FROM payments")
	check(workers+1, "SELECT COUNT(*) FROM journal_entries")
	check(2*(workers+1), "SELECT COUNT(*) FROM postings")
	check(2, "SELECT COUNT(*) FROM ledger_accounts WHERE revision=?", workers+1)
	check(0, "SELECT SUM(amount_minor) FROM postings")
	run("UPDATE payment_channels SET state='disabled'")
	must(s.SeedSandbox(ctx))
	methods, err = s.PaymentMethods(ctx, user, org)
	must(err)
	if len(methods) != 0 {
		t.Fatal("disabled merchant re-enabled")
	}
	if _, err := s.StartCheckout(ctx, user, org, newOrder(), method, newID()); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabled merchant checkout %v", err)
	}
	if _, err := s.BookSandbox(ctx, event); !errors.Is(err, ErrNotFound) {
		t.Errorf("disabled merchant callback %v", err)
	}
}
