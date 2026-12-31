package commerce

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestReconciliationNet(t *testing.T) {
	for _, tc := range []struct {
		booked, refunded uint64
		want             int64
		err              error
	}{
		{math.MaxUint64, math.MaxUint64 - 1, 1, nil},
		{0, 1, -1, nil},
		{math.MaxInt64, 0, math.MaxInt64, nil},
		{math.MaxInt64 + 1, 0, 0, ErrConflict},
		{0, math.MaxInt64 + 1, math.MinInt64, nil},
		{0, math.MaxInt64 + 2, 0, ErrConflict},
	} {
		if got, err := reconciliationNet(tc.booked, tc.refunded); got != tc.want || !errors.Is(err, tc.err) {
			t.Fatalf("net(%d,%d) = %d %v, want %d %v", tc.booked, tc.refunded, got, err, tc.want, tc.err)
		}
	}
}

func TestRefundWorkflowBooksReversalAndRevokesOnFullRefund(t *testing.T) {
	db := isolatedDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	svc := New(db)
	if err := svc.SeedCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	plans, err := svc.CatalogPage(ctx, "", "", 100)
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
	verifyPages := func(state string, refunded int64) {
		t.Helper()
		for _, admin := range []bool{false, true} {
			after := ""
			seen := false
			for i := 0; i < 2; i++ {
				var rows []Transaction
				var err error
				if admin {
					rows, err = svc.AdminPaymentsPage(ctx, after, 1)
				} else {
					rows, err = svc.TransactionsPage(ctx, user, org, after, 1)
				}
				if err != nil || len(rows) != 2-i || rows[0].ID == after {
					t.Fatalf("receipts admin=%v page %d: %+v %v", admin, i, rows, err)
				}
				item := rows[0]
				after = item.ID
				if item.OrderID == orderID {
					if seen || item.AmountMinor != strconv.FormatInt(amount, 10) || item.State != state ||
						item.RefundedMinor != strconv.FormatInt(refunded, 10) || item.NetMinor != strconv.FormatInt(amount-refunded, 10) {
						t.Fatalf("refund receipt %+v", item)
					}
					seen = true
				}
			}
			if !seen {
				t.Fatalf("receipt omitted (admin=%v)", admin)
			}
		}
	}
	verifyPages("partial_refund", firstAmount)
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
	if replay, err := svc.ReconcilePaymentChannel(ctx, staff, "reconcile-open", methods[0].ID, "2001-01-01", "CNY", 1); err != nil || replay != discrepancy {
		t.Fatalf("reconciliation replay = %+v, want %+v, %v", replay, discrepancy, err)
	}
	list, err := svc.ReconciliationsPage(ctx, staff, "", 20)
	if err != nil || len(list) != 2 {
		t.Fatalf("reconciliation list = %+v, %v", list, err)
	}
	for _, entry := range list {
		if entry != matched && entry != discrepancy {
			t.Fatalf("reconciliation changed after reload: %+v", entry)
		}
	}
	var activeEntitlements int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entitlements e JOIN contracts c ON c.id=e.contract_id
 JOIN order_items i ON i.id=c.original_item WHERE i.order_id=UNHEX(?) AND e.state='active'`, orderID).Scan(&activeEntitlements); err != nil || activeEntitlements == 0 {
		t.Fatalf("partial refund revoked entitlements: %d, %v", activeEntitlements, err)
	}
	exec(`INSERT INTO renewal_mandates(id,contract_id,payment_ref,max_minor,currency,next_due_at)
 VALUES(UNHEX(?),UNHEX(?),'{}',1000,'CNY',UTC_TIMESTAMP(6))`, newID(), contractID)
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
	verifyPages("refunded", amount)
	var remaining int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM entitlements e JOIN contracts c ON c.id=e.contract_id
 JOIN order_items i ON i.id=c.original_item WHERE i.order_id=UNHEX(?) AND e.state NOT IN ('revoked','expired')`, orderID).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("entitlements after full refund = %d, %v", remaining, err)
	}
	if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM renewal_mandates WHERE revoked_at IS NULL").Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("active mandates after full refund = %d, %v", remaining, err)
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

func TestRefundReversesOnlyTheDeliveredRenewalTerm(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.items = f.items[:1]
	f.items[0].Quantity = 1
	f.paid()
	f.process(true)
	f.exec("UPDATE payment_channels SET account_key='local',signing_ref='sandbox:local'")
	f.exec("UPDATE contracts SET valid_until='2096-01-31 01:23:45.678901'")
	var id string
	if err := f.db.QueryRowContext(f.ctx, "SELECT LOWER(HEX(id)) FROM contracts").Scan(&id); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO renewal_mandates(id,contract_id,payment_ref,max_minor,currency,next_due_at,retry_at)
 VALUES(UNHEX(?),UNHEX(?),'{}',1000,'CNY',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, newID(), id)
	q, err := f.RenewContractQuote(f.ctx, f.actor, f.org, id, newID(), f.items[0].PriceID)
	if err != nil {
		t.Fatal(err)
	}
	order, err := f.Place(f.ctx, f.actor, f.org, newID(), q.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.CheckoutSandbox(f.ctx, f.actor, f.org, order, f.merchant, newID()); err != nil {
		t.Fatal(err)
	}
	f.process(true)
	f.count(1, "SELECT COUNT(*) FROM renewal_mandates WHERE retry_at IS NULL AND next_due_at='2096-02-26 01:23:45.678901'")
	staff := newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))`, newID(), staff)
	amount, _ := strconv.ParseInt(q.AmountMinor, 10, 64)
	refund, err := f.RequestRefund(f.ctx, f.actor, f.org, order, newID(), amount, "renewal")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.ReviewRefund(f.ctx, staff, newID(), refund.ID, "approve", "verified"); err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE contract_changes SET extended_microseconds=NULL")
	if _, err = f.SubmitRefund(f.ctx, staff, refund.ID, newID()); !errors.Is(err, ErrConflict) {
		t.Fatalf("legacy untracked term: %v", err)
	}
	f.exec("UPDATE contract_changes SET extended_microseconds=29*86400000000")
	for range 2 {
		if _, err = f.SubmitRefund(f.ctx, staff, refund.ID, newID()); err != nil {
			t.Fatal(err)
		}
	}
	f.count(1, "SELECT COUNT(*) FROM contracts WHERE state='active' AND valid_until='2096-01-31 01:23:45.678901'")
	f.count(0, "SELECT COUNT(*) FROM renewal_mandates WHERE revoked_at IS NULL")
}

func TestUnfulfilledRefundGuardAndHistoricalHold(t *testing.T) {
	f := newFulfillmentFixture(t)
	ev := f.paid()
	staff := newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	f.exec("INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))", newID(), staff)
	if _, err := f.AdminCreateRefund(f.ctx, staff, newID(), ev.payment, 1, "before fulfillment"); !errors.Is(err, ErrConflict) {
		t.Fatalf("unfulfilled refund: %v", err)
	}
	id := newID()
	f.exec(`INSERT INTO refunds(id,payment_id,request_key,amount_minor,reason,state,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,1,'legacy','approved',UTC_TIMESTAMP(6))`, id, ev.payment, newID())
	if _, err := f.SubmitRefund(f.ctx, staff, id, newID()); !errors.Is(err, ErrConflict) {
		t.Fatalf("unfulfilled submission: %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM refunds WHERE state='approved' AND channel_ref IS NULL")
	f.exec("UPDATE refunds SET state='submitted',submitted_at=UTC_TIMESTAMP(6)-INTERVAL 2 DAY")
	if _, err := f.SubmitRefund(f.ctx, staff, id, newID()); !errors.Is(err, ErrConflict) {
		t.Fatalf("historical refund submission: %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM refunds WHERE state='submitted' AND channel_ref IS NOT NULL")
	if ok, err := f.FulfillNext(f.ctx); !ok || !errors.Is(err, ErrConflict) {
		t.Fatalf("unresolved refund fulfilled: %v, %v", ok, err)
	}
	f.count(0, "SELECT COUNT(*) FROM entitlements")
	f.count(0, "SELECT COUNT(*) FROM journal_entries WHERE reason='refund.settled'")
}

func TestHistoricalStripeRefundRecoversByMetadataBeforeDelivery(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.items = f.items[:1]
	f.items[0].Quantity = 1
	f.exec("UPDATE payment_channels SET account_key='local',signing_ref='sandbox:local'")
	methods, err := f.PaymentMethods(f.ctx, f.actor, f.org)
	if err != nil || len(methods) != 1 {
		t.Fatalf("methods %v %v", methods, err)
	}
	quote, err := f.Quote(f.ctx, f.actor, f.org, newID(), QuoteInput{ProjectID: f.project, Currency: "CNY", Items: f.items})
	if err != nil {
		t.Fatal(err)
	}
	order, err := f.Place(f.ctx, f.actor, f.org, newID(), quote.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.CheckoutSandbox(f.ctx, f.actor, f.org, order, methods[0].ID, newID()); err != nil {
		t.Fatal(err)
	}
	staff, refundID := newID(), newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	f.exec("INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX(REPEAT('00',16)))", newID(), staff)
	var lookups atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("historical refund was resubmitted")
			http.Error(w, "unexpected POST", 400)
			return
		}
		switch r.URL.Path {
		case "/v1/refunds":
			if r.URL.Query().Get("payment_intent") != "pi_lost" {
				t.Error("unscoped refund lookup")
			}
			lookups.Add(1)
			_, _ = fmt.Fprintf(w, `{"data":[{"id":"re_lost","payment_intent":"pi_lost","metadata":{"refund_id":%q}}],"has_more":false}`, refundID)
		case "/v1/refunds/re_lost":
			_, _ = fmt.Fprintf(w, `{"id":"re_lost","payment_intent":"pi_lost","amount":%s,"currency":"cny","status":"succeeded"}`, quote.AmountMinor)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	config, _ := writeStripeConfig(t, server.URL)
	f.exec("UPDATE payment_channels SET method='stripe',signing_ref=?", "file:"+config)
	f.exec("UPDATE payments SET transaction_id='pi_lost'")
	f.exec("UPDATE ledger_accounts SET account_key='stripe_clearing' WHERE account_key='sandbox_clearing'")
	f.exec(`INSERT INTO refunds(id,payment_id,request_key,amount_minor,reason,state,created_at,submitted_at)
 SELECT UNHEX(?),id,?,amount_minor,'legacy','submitted',UTC_TIMESTAMP(6)-INTERVAL 2 DAY,UTC_TIMESTAMP(6)-INTERVAL 2 DAY FROM payments`, refundID, newID())
	f.exec(`CREATE TRIGGER fail_refund BEFORE INSERT ON postings FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='interrupted'`)
	if _, err := f.SubmitRefund(f.ctx, staff, refundID, newID()); err == nil {
		t.Fatal("failed ledger accepted")
	}
	f.count(1, "SELECT COUNT(*) FROM refunds WHERE state='submitted' AND channel_ref='re_lost'")
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE delivered_at IS NULL")
	f.exec("DROP TRIGGER fail_refund")
	for range 2 {
		got, err := f.SubmitRefund(f.ctx, staff, refundID, newID())
		if err != nil || got.State != "settled" || got.ChannelRef != "re_lost" {
			t.Fatalf("recovery %+v: %v", got, err)
		}
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookups %d", lookups.Load())
	}
	f.process(false)
	f.count(1, "SELECT COUNT(*) FROM orders WHERE state='refunded'")
	f.count(1, "SELECT COUNT(*) FROM journal_entries WHERE reason='refund.settled'")
	f.count(0, "SELECT COUNT(*) FROM entitlements")
}
