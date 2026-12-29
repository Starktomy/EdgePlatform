package commerce

import (
	"errors"
	"testing"
)

func TestCancelOrderLifecycleAndPaymentGuard(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.items = f.items[:1]
	f.items[0].Quantity = 1
	place := func() string {
		t.Helper()
		quote, err := f.Quote(f.ctx, f.actor, f.org, newID(), QuoteInput{
			ProjectID: f.project, Currency: "CNY", Items: f.items,
		})
		if err != nil {
			t.Fatal(err)
		}
		order, err := f.Place(f.ctx, f.actor, f.org, newID(), quote.ID)
		if err != nil {
			t.Fatal(err)
		}
		return order
	}
	viewer := newID()
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, viewer, viewer+"@example.test")
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'viewer')", f.org, viewer)
	order := place()
	if _, err := f.CancelOrder(f.ctx, viewer, f.org, "viewer", order, "not allowed"); !errors.Is(err, ErrDenied) {
		t.Fatalf("viewer cancellation = %v", err)
	}
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "empty", order, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty cancellation reason = %v", err)
	}
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "bad-reason", order, " reason"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("untrimmed cancellation reason = %v", err)
	}
	otherOrg := newID()
	f.exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'other')", otherOrg)
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", otherOrg, f.actor)
	if _, err := f.CancelOrder(f.ctx, f.actor, otherOrg, "foreign-order", order, "wrong org"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-organization cancellation = %v", err)
	}
	requestID := newID()
	ctx := WithRequestID(f.ctx, requestID)
	if id, err := f.CancelOrder(ctx, f.actor, f.org, "cancel-1", order, "Changed plans"); err != nil || id != order {
		t.Fatalf("cancel = %q, %v", id, err)
	}
	detail, err := f.Detail(f.ctx, f.actor, f.org, order)
	if err != nil || detail.State != "cancelled" {
		t.Fatalf("cancelled order = %+v, %v", detail, err)
	}
	if id, err := f.CancelOrder(ctx, f.actor, f.org, "cancel-1", order, "Changed plans"); err != nil || id != order {
		t.Fatalf("cancel replay = %q, %v", id, err)
	}
	if _, err := f.CancelOrder(ctx, f.actor, f.org, "cancel-1", order, "Different reason"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different replay = %v", err)
	}
	if _, err := f.CancelOrder(ctx, f.actor, f.org, "cancel-2", order, "Changed plans"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second cancellation = %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='order.cancelled' AND request_id=UNHEX(?)", requestID)

	// A pending sandbox attempt belongs only to the local simulator, so it can
	// be failed with the order and the later capture is rejected.
	if err := f.SeedSandbox(f.ctx); err != nil {
		t.Fatal(err)
	}
	methods, err := f.PaymentMethods(f.ctx, f.actor, f.org)
	if err != nil || len(methods) != 1 {
		t.Fatalf("sandbox methods = %+v, %v", methods, err)
	}
	sandboxOrder := place()
	attempt, err := f.StartCheckout(f.ctx, f.actor, f.org, sandboxOrder, methods[0].ID, "sandbox-attempt")
	if err != nil || attempt.State != "pending" {
		t.Fatalf("pending sandbox attempt = %+v, %v", attempt, err)
	}
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "cancel-sandbox", sandboxOrder, "No payment"); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM payment_attempts WHERE id=UNHEX(?) AND state='failed'", attempt.ID)
	if _, err := f.CheckoutSandboxAttempt(f.ctx, attempt); !errors.Is(err, ErrConflict) && !errors.Is(err, ErrExpired) {
		t.Fatalf("book after cancellation = %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM payments WHERE order_id=UNHEX(?)", sandboxOrder)

	// An in-flight external attempt might still capture funds. Refuse to cancel
	// until the provider state has been reconciled.
	channel := newID()
	f.exec(`INSERT INTO payment_channels(id,method,account_key,signing_ref,state)
 VALUES(UNHEX(?),'stripe','test','file:/tmp/not-read-by-checkout','enabled')`, channel)
	stripeOrder := place()
	if _, err := f.StartCheckout(f.ctx, f.actor, f.org, stripeOrder, channel, "stripe-attempt"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "cancel-stripe", stripeOrder, "Stop"); !errors.Is(err, ErrPaymentPending) {
		t.Fatalf("stripe cancellation = %v", err)
	}
	detail, err = f.Detail(f.ctx, f.actor, f.org, stripeOrder)
	if err != nil || detail.State != "pending" {
		t.Fatalf("blocked order = %+v, %v", detail, err)
	}
	f.count(1, "SELECT COUNT(*) FROM payment_attempts WHERE order_id=UNHEX(?) AND state='pending'", stripeOrder)

	paidOrder := place()
	if _, err := f.CheckoutSandbox(f.ctx, f.actor, f.org, paidOrder, methods[0].ID, "sandbox-payment"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "cancel-paid", paidOrder, "Too late"); !errors.Is(err, ErrConflict) {
		t.Fatalf("paid order cancellation = %v", err)
	}
	f.process(true)
	var contract string
	if err := f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(c.id)) FROM contracts c
 JOIN order_items i ON i.id=c.original_item JOIN orders o ON o.id=i.order_id WHERE o.id=UNHEX(?)`, paidOrder).
		Scan(&contract); err != nil {
		t.Fatal(err)
	}
	mandate := newID()
	f.exec(`INSERT INTO renewal_mandates(id,contract_id,payment_ref,max_minor,currency,next_due_at)
 VALUES(UNHEX(?),UNHEX(?),'{}',1000,'CNY',UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, mandate, contract)
	quote, err := f.RenewContractQuote(f.ctx, f.actor, f.org, contract, newID(), f.items[0].PriceID)
	if err != nil {
		t.Fatal(err)
	}
	renewalOrder, err := f.Place(f.ctx, f.actor, f.org, newID(), quote.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE orders SET renewal_mandate_id=UNHEX(?),renewal_due_at=UTC_TIMESTAMP(6)+INTERVAL 1 DAY
 WHERE id=UNHEX(?)`, mandate, renewalOrder)
	if _, err := f.CancelOrder(f.ctx, f.actor, f.org, "cancel-renewal", renewalOrder, "Automatic"); !errors.Is(err, ErrPaymentPending) {
		t.Fatalf("automatic renewal cancellation = %v", err)
	}
}
