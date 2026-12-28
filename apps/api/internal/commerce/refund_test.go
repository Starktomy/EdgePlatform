package commerce

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestRefundWorkflowBooksReversalAndRevokesOnFullRefund(t *testing.T) {
	db := isolatedDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	svc := New(db)
	if err := svc.SeedCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	plans, err := svc.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	org, project, user, staff := newID(), newID(), newID(), newID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'refund')", org)
	exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')", project, org)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)", user, user+"@example.test")
	exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", org, user)
	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))`, newID(), staff)
	quote, err := svc.Quote(ctx, user, org, newID(), QuoteInput{Currency: "CNY", ProjectID: project,
		Items: []QuoteItem{{PriceID: plans[0].Prices[0].ID, Quantity: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	orderID, err := svc.Place(ctx, user, org, newID(), quote.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.SeedSandbox(ctx); err != nil {
		t.Fatal(err)
	}
	methods, err := svc.PaymentMethods(ctx, user, org)
	if err != nil || len(methods) != 1 {
		t.Fatalf("methods = %+v, %v", methods, err)
	}
	attempt, err := svc.CheckoutSandbox(ctx, user, org, orderID, methods[0].ID, "refund-payment")
	if err != nil || attempt.State != "succeeded" {
		t.Fatalf("checkout = %+v, %v", attempt, err)
	}
	if found, err := svc.FulfillNext(ctx); err != nil || !found {
		t.Fatalf("fulfillment = %t, %v", found, err)
	}
	var paymentID string
	var amount int64
	if err = db.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),amount_minor FROM payments WHERE order_id=UNHEX(?)`, orderID).
		Scan(&paymentID, &amount); err != nil {
		t.Fatal(err)
	}
	var contractID, priceID string
	var expiryBefore int64
	if err = db.QueryRowContext(ctx, `SELECT LOWER(HEX(c.id)),LOWER(HEX(pr.id)),
 TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.valid_until)
 FROM contracts c JOIN order_items i ON i.id=c.original_item JOIN prices pr ON pr.plan_version=c.plan_version
 WHERE i.order_id=UNHEX(?) AND pr.period_key='month' LIMIT 1`, orderID).Scan(&contractID, &priceID, &expiryBefore); err != nil {
		t.Fatal(err)
	}
	renewal, err := svc.RenewContractQuote(ctx, user, org, contractID, "renewal-quote", priceID)
	if err != nil {
		t.Fatal(err)
	}
	renewalOrder, err := svc.Place(ctx, user, org, "renewal-order", renewal.ID)
	if err != nil {
		t.Fatal(err)
	}
	renewalAttempt, err := svc.CheckoutSandbox(ctx, user, org, renewalOrder, methods[0].ID, "renewal-payment")
	if err != nil || renewalAttempt.State != "succeeded" {
		t.Fatalf("renewal checkout = %+v, %v", renewalAttempt, err)
	}
	if found, err := svc.FulfillNext(ctx); err != nil || !found {
		t.Fatalf("renewal fulfillment = %t, %v", found, err)
	}
	var expiryAfter int64
	if err = db.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),valid_until) FROM contracts WHERE id=UNHEX(?)`, contractID).
		Scan(&expiryAfter); err != nil || expiryAfter < expiryBefore+27*86400 {
		t.Fatalf("contract expiry before=%d after=%d err=%v", expiryBefore, expiryAfter, err)
	}
	var contracts int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM contracts c JOIN order_items i ON i.id=c.original_item WHERE i.order_id=UNHEX(?)`, orderID).
		Scan(&contracts); err != nil || contracts != 1 {
		t.Fatalf("renewal created a replacement contract: %d, %v", contracts, err)
	}
	firstAmount := amount / 2
	first, err := svc.RequestRefund(ctx, user, org, orderID, "refund-one", firstAmount, "partial service issue")
	if err != nil || first.State != "requested" {
		t.Fatalf("request refund = %+v, %v", first, err)
	}
	if replay, err := svc.RequestRefund(ctx, user, org, orderID, "refund-one", firstAmount, "partial service issue"); err != nil || replay.ID != first.ID {
		t.Fatalf("refund replay = %+v, %v", replay, err)
	}
	if _, err = svc.ReviewRefund(ctx, staff, "review-one", first.ID, "approve", "approved partial refund"); err != nil {
		t.Fatal(err)
	}
	first, err = svc.SubmitRefund(ctx, staff, first.ID, "submit-one")
	if err != nil || first.State != "settled" || first.ChannelRef == "" {
		t.Fatalf("first refund = %+v, %v", first, err)
	}
	var paymentState, orderState string
	if err = db.QueryRowContext(ctx, "SELECT state FROM payments WHERE id=UNHEX(?)", paymentID).Scan(&paymentState); err != nil || paymentState != "partial_refund" {
		t.Fatalf("payment state = %q, %v", paymentState, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&orderState); err != nil || orderState != "partial_refund" {
		t.Fatalf("order state = %q, %v", orderState, err)
	}
	expectedNet := 2*amount - firstAmount
	matched, err := svc.ReconcilePaymentChannel(ctx, staff, "reconcile-matched", methods[0].ID,
		time.Now().UTC().Format("2006-01-02"), "CNY", expectedNet)
	if err != nil || matched.State != "matched" || matched.BookedMinor != strconv.FormatInt(expectedNet, 10) {
		t.Fatalf("matched reconciliation = %+v, %v", matched, err)
	}
	discrepancy, err := svc.ReconcilePaymentChannel(ctx, staff, "reconcile-open", methods[0].ID, "2001-01-01", "CNY", 1)
	if err != nil || discrepancy.State != "discrepancy" || discrepancy.BookedMinor != "0" {
		t.Fatalf("discrepancy reconciliation = %+v, %v", discrepancy, err)
	}
	list, err := svc.ReconciliationsPage(ctx, staff, "", 20)
	if err != nil || len(list) != 2 {
		t.Fatalf("reconciliation list = %+v, %v", list, err)
	}
	var activeEntitlements int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entitlements e JOIN contracts c ON c.id=e.contract_id
 JOIN order_items i ON i.id=c.original_item WHERE i.order_id=UNHEX(?) AND e.state='active'`, orderID).Scan(&activeEntitlements); err != nil || activeEntitlements == 0 {
		t.Fatalf("partial refund revoked entitlements: %d, %v", activeEntitlements, err)
	}
	second, err := svc.RequestRefund(ctx, user, org, orderID, "refund-two", amount-firstAmount, "remaining amount")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ReviewRefund(ctx, staff, "review-two", second.ID, "approve", "approved remainder"); err != nil {
		t.Fatal(err)
	}
	second, err = svc.SubmitRefund(ctx, staff, second.ID, "submit-two")
	if err != nil || second.State != "settled" {
		t.Fatalf("second refund = %+v, %v", second, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT state FROM payments WHERE id=UNHEX(?)", paymentID).Scan(&paymentState); err != nil || paymentState != "refunded" {
		t.Fatalf("payment state = %q, %v", paymentState, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&orderState); err != nil || orderState != "refunded" {
		t.Fatalf("order state = %q, %v", orderState, err)
	}
	var remaining int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entitlements e JOIN contracts c ON c.id=e.contract_id
 JOIN order_items i ON i.id=c.original_item WHERE i.order_id=UNHEX(?) AND e.state NOT IN ('revoked','expired')`, orderID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("entitlements after full refund = %d, %v", remaining, err)
	}
	var deferred, clearing int64
	if err = db.QueryRowContext(ctx, `SELECT COALESCE(SUM(CASE WHEN a.account_key='deferred_revenue' THEN p.amount_minor ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN a.account_key='sandbox_clearing' THEN p.amount_minor ELSE 0 END),0)
 FROM journal_entries j JOIN postings p ON p.entry_id=j.id JOIN ledger_accounts a ON a.id=p.account_id
 WHERE j.reason='refund.settled'`).Scan(&deferred, &clearing); err != nil || deferred != amount || clearing != -amount {
		t.Fatalf("refund postings deferred=%d clearing=%d amount=%d err=%v", deferred, clearing, amount, err)
	}
	if _, err = svc.RequestRefund(ctx, user, org, orderID, "refund-over", 1, "too much"); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrConflict) {
		t.Fatalf("refund on closed order = %v", err)
	}
	if value, err := strconv.ParseInt(second.AmountMinor, 10, 64); err != nil || value != amount-firstAmount {
		t.Fatalf("second amount = %q, %v", second.AmountMinor, err)
	}
}
