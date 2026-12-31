package commerce

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fulfillmentFixture struct {
	*Service
	t                             *testing.T
	ctx                           context.Context
	actor, org, project, merchant string
	items                         []QuoteItem
}

func newFulfillmentFixture(t *testing.T) *fulfillmentFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	f := &fulfillmentFixture{Service: New(isolatedDB(t)), t: t, ctx: ctx, actor: newID(), org: newID(), project: newID(), merchant: newID()}
	if err := f.SeedCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	plans, err := f.CatalogPage(ctx, "", "", 100)
	if err != nil || len(plans) != 3 {
		t.Fatalf("plans: %v %v", plans, err)
	}
	// Two units of a two-line bundle plus one single-line unit.
	f.exec("INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),2,'cdn','{}')", plans[0].ID)
	f.items = []QuoteItem{{PriceID: plans[0].Prices[0].ID, Quantity: 2}, {PriceID: plans[1].Prices[0].ID, Quantity: 1}}
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES (UNHEX(?),'customer',?,1)", f.actor, f.actor+"@example.test")
	f.exec("INSERT INTO organizations(id,name) VALUES (UNHEX(?),'test')", f.org)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES (UNHEX(?),UNHEX(?),'default')", f.project, f.org)
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES (UNHEX(?),UNHEX(?),'owner')", f.org, f.actor)
	f.exec("INSERT INTO payment_channels(id,method,account_key,signing_ref,state) VALUES (UNHEX(?),'sandbox','test','local','enabled')", f.merchant)
	return f
}

func (f *fulfillmentFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fulfillmentFixture) count(want int, query string, args ...any) {
	f.t.Helper()
	var got int
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&got); err != nil || got != want {
		f.t.Fatalf("want %d, got %d (%v) for %s", want, got, err, query)
	}
}

func (f *fulfillmentFixture) paid() paidEvent {
	f.t.Helper()
	q, err := f.Quote(f.ctx, f.actor, f.org, newID(), QuoteInput{ProjectID: f.project, Currency: "CNY", Items: f.items})
	if err != nil {
		f.t.Fatal(err)
	}
	order, err := f.Place(f.ctx, f.actor, f.org, newID(), q.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	ev := paidEvent{order: order, payment: newID(), id: newID()}
	f.exec("UPDATE orders SET state='paid' WHERE id=UNHEX(?)", order)
	f.exec(`INSERT INTO payments (id,order_id,merchant_id,transaction_id,amount_minor,currency,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'CNY','booked')`, ev.payment, order, f.merchant, newID(), q.AmountMinor)
	f.exec(`INSERT INTO journal_entries(id,org_id,reason,source_key,currency,posted_at)
 VALUES(UNHEX(?),UNHEX(?),'payment.booked',?,'CNY','2024-01-31 03:04:05.123456')`, newID(), f.org, ev.payment)
	f.exec(`INSERT INTO event_outbox(event_id,destination,aggregate_id,seq,event_type,payload_ref,due_at)
 VALUES(UNHEX(?),'fulfillment',UNHEX(?),1,'order.paid',?,UTC_TIMESTAMP(6))`, ev.id, ev.order, ev.payment)
	return ev
}

func (f *fulfillmentFixture) process(want bool) {
	f.t.Helper()
	if got, err := f.FulfillNext(f.ctx); err != nil || got != want {
		f.t.Fatalf("claimed %v, want %v, error %v", got, want, err)
	}
}

func TestFulfillmentReplay(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.process(false)
	ev := f.paid()
	f.exec("UPDATE quotes SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 DAY")
	f.exec("UPDATE prices SET period_key='year',amount_minor=1")
	f.exec("UPDATE products SET state='hidden'")
	f.process(true)
	f.process(false)
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE attempts=1 AND delivered_at IS NOT NULL")
	f.count(1, "SELECT COUNT(*) FROM orders WHERE state='completed'")
	f.count(3, "SELECT COUNT(*) FROM contracts WHERE state='active' AND valid_until='2024-02-29 03:04:05.123456'")
	f.count(5, `SELECT COUNT(*) FROM contracts c JOIN entitlements e ON e.contract_id=c.id
 JOIN fulfillments f ON f.entitlement_id=e.id AND f.item_id=c.original_item
 WHERE e.state='active' AND e.revision=1 AND f.state='ready' AND f.job_id IS NULL AND f.project_id=UNHEX(?)`, f.project)
	f.count(0, "SELECT COUNT(*) FROM jobs")

	f.exec("UPDATE event_outbox SET delivered_at=NULL")
	f.process(true)
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE attempts=2 AND delivered_at IS NOT NULL")
	f.count(1, "SELECT COUNT(*) FROM event_inbox WHERE event_id=UNHEX(?)", ev.id)
	f.count(1, `SELECT COUNT(*) FROM platform_audit WHERE resource_id=UNHEX(?) AND org_id=UNHEX(?)
 AND request_id=UNHEX(?) AND action='order.completed'`, ev.order, f.org, ev.id)
	f.exec("UPDATE event_outbox SET delivered_at=NULL,payload_ref=?", newID())
	if ok, err := f.FulfillNext(f.ctx); !ok || !errors.Is(err, ErrConflict) {
		t.Fatalf("payload change: %v, %v", ok, err)
	}
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE attempts=3 AND delivered_at IS NULL AND due_at>UTC_TIMESTAMP(6)")
	f.count(3, "SELECT COUNT(*) FROM contracts")
	f.count(5, "SELECT COUNT(*) FROM entitlements")
	f.count(5, "SELECT COUNT(*) FROM fulfillments")
}

func TestFulfillmentConcurrent(t *testing.T) {
	f := newFulfillmentFixture(t)
	const n = 8
	first := f.paid()
	for i := 1; i < n; i++ {
		f.paid()
	}
	// A locked head must not block another eligible order.
	lock, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err := lock.ExecContext(f.ctx, "UPDATE event_outbox SET attempts=9 WHERE event_id=UNHEX(?)", first.id); err != nil {
		f.t.Fatal(err)
	}
	f.process(true)
	if err := lock.Rollback(); err != nil {
		f.t.Fatal(err)
	}

	var wg sync.WaitGroup
	var completed atomic.Int64
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				got, err := f.FulfillNext(f.ctx)
				if err != nil {
					t.Error(err)
					return
				}
				if !got {
					return
				}
				completed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := completed.Load(); got != n-1 {
		t.Fatalf("concurrent completions %d, want %d", got, n-1)
	}
	f.count(n, "SELECT COUNT(*) FROM event_outbox WHERE attempts=1 AND delivered_at IS NOT NULL")
	f.count(n, "SELECT COUNT(*) FROM event_inbox")
	f.count(n, "SELECT COUNT(*) FROM orders WHERE state='completed'")
	f.count(n*3, "SELECT COUNT(*) FROM contracts WHERE state='active'")
	f.count(n*5, "SELECT COUNT(*) FROM entitlements WHERE state='active'")
	f.count(n*5, "SELECT COUNT(*) FROM fulfillments WHERE state='ready'")
}

func TestFulfillmentReplicaTakesOverUncommittedGrants(t *testing.T) {
	f := newFulfillmentFixture(t)
	ev := f.paid()
	workerCtx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	tx, err := f.db.BeginTx(workerCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked int
	if err := tx.QueryRowContext(workerCtx, "SELECT 1 FROM event_outbox WHERE event_id=UNHEX(?) FOR UPDATE", ev.id).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	if err := ev.apply(workerCtx, tx); err != nil {
		t.Fatal(err)
	}
	// Stop after the final business write but before the event and grants
	// commit. A second replica can neither claim nor see those grants.
	peer := New(f.db)
	if found, err := peer.FulfillNext(f.ctx); err != nil || found {
		t.Fatalf("claimed in-flight event: %v, %v", found, err)
	}
	f.count(0, "SELECT COUNT(*) FROM contracts")
	f.count(0, "SELECT COUNT(*) FROM event_inbox")
	cancel()
	// database/sql cancels the transaction asynchronously. The outbox
	// lock is released by rollback, without waiting for a polling lease.
	for {
		found, err := peer.FulfillNext(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if found {
			break
		}
		time.Sleep(time.Millisecond)
	}
	f.process(false)
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE delivered_at IS NOT NULL AND attempts=1")
	f.count(1, "SELECT COUNT(*) FROM event_inbox")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='order.completed'")
	f.count(3, "SELECT COUNT(*) FROM contracts WHERE state='active'")
	f.count(5, "SELECT COUNT(*) FROM entitlements WHERE state='active'")
}

func TestFulfillmentRollbackAndRetry(t *testing.T) {
	f := newFulfillmentFixture(t)
	first := f.paid()
	next := f.paid()
	// Inject an error at the last business write, after all lifecycle edges.
	f.exec(`CREATE TRIGGER fail_fulfillment BEFORE INSERT ON platform_audit
 FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='test audit failure'`)
	if claimed, err := f.FulfillNext(f.ctx); !claimed || err == nil {
		t.Fatalf("fault injection: %v, %v", claimed, err)
	}
	f.exec("DROP TRIGGER fail_fulfillment")
	f.count(2, "SELECT COUNT(*) FROM orders WHERE state='paid'")
	f.count(1, `SELECT COUNT(*) FROM event_outbox WHERE event_id=UNHEX(?) AND attempts=1
 AND due_at>UTC_TIMESTAMP(6) AND delivered_at IS NULL`, first.id)
	for _, table := range []string{"contracts", "entitlements", "fulfillments", "event_inbox"} {
		f.count(0, "SELECT COUNT(*) FROM "+table)
	}

	f.process(true)
	f.count(1, "SELECT COUNT(*) FROM orders WHERE id=UNHEX(?) AND state='completed'", next.order)
	f.process(false)
	f.exec("UPDATE event_outbox SET due_at=UTC_TIMESTAMP(6) WHERE event_id=UNHEX(?)", first.id)
	f.process(true)
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE event_id=UNHEX(?) AND attempts=2 AND delivered_at IS NOT NULL", first.id)
	f.count(2, "SELECT COUNT(*) FROM orders WHERE state='completed'")
	f.count(2, "SELECT COUNT(*) FROM event_inbox")
	f.count(2, "SELECT COUNT(*) FROM platform_audit WHERE action='order.completed'")
	f.count(6, "SELECT COUNT(*) FROM contracts WHERE state='active'")
	f.count(10, "SELECT COUNT(*) FROM fulfillments WHERE state='ready'")
}

func TestFulfillmentValidation(t *testing.T) {
	f := newFulfillmentFixture(t)
	ev := f.paid()
	f.exec("UPDATE event_outbox SET seq=2")
	f.process(false)
	f.exec("UPDATE event_outbox SET seq=1,event_type='order.cancelled'")
	f.process(false)
	f.exec("UPDATE event_outbox SET event_type='order.paid',destination='notifications'")
	f.process(false)
	f.exec("UPDATE event_outbox SET destination='fulfillment',claim_until=UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,claimed_by=UNHEX(?)", newID())
	f.process(false)
	f.exec("UPDATE event_outbox SET claim_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE attempts=0")
	invalid := func() {
		t.Helper()
		if ok, err := f.FulfillNext(f.ctx); !ok || !errors.Is(err, ErrConflict) {
			t.Fatalf("expected invalid event: %v, %v", ok, err)
		}
		f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE delivered_at IS NULL AND due_at>UTC_TIMESTAMP(6)")
		f.count(0, "SELECT COUNT(*) FROM event_inbox")
		f.count(0, "SELECT COUNT(*) FROM contracts")
		f.exec("UPDATE event_outbox SET due_at=UTC_TIMESTAMP(6)")
	}
	f.exec("UPDATE event_outbox SET payload_ref='not-a-payment'")
	invalid()
	f.exec("UPDATE event_outbox SET payload_ref=?", ev.payment)
	f.exec("UPDATE orders SET state='pending'")
	invalid()
	f.exec("UPDATE orders SET state='paid'")
	f.exec("UPDATE payments SET state='verified'")
	invalid()
	f.exec("UPDATE payments SET state='booked',amount_minor=amount_minor+1")
	invalid()
	f.exec("UPDATE payments SET amount_minor=amount_minor-1,currency='USD'")
	invalid()
	f.exec("UPDATE payments SET currency='CNY'")
	f.exec("UPDATE journal_entries SET source_key=?", newID())
	invalid()
	f.exec("UPDATE journal_entries SET source_key=?", ev.payment)
	f.exec("UPDATE order_items SET action_key='renew'")
	invalid()
	// Total remains correct but the unit prices no longer match the quote.
	f.exec("UPDATE order_items SET action_key='new',amount_minor=IF(amount_minor=2900,3000,4700)")
	invalid()
	f.exec("UPDATE order_items SET amount_minor=IF(amount_minor=3000,2900,4900)")
	f.exec("UPDATE orders SET quote=JSON_SET(quote,'$.lines[0].period','year')")
	invalid()
	f.exec("UPDATE orders o JOIN quotes q ON o.quote_id=q.id SET o.quote=q.snapshot")
	f.process(true)
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE delivered_at IS NOT NULL AND claim_until IS NULL AND claimed_by IS NULL")
}
