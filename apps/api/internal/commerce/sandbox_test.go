package commerce

import (
	"errors"
	"testing"
	"time"
)

// Exercise the real checkout, outbox, worker and read models with a restart
// between them. This test uses an isolated schema and bypasses no payment step.
func TestSandboxOrderRecovery(t *testing.T) {
	f := newFulfillmentFixture(t)
	ctx := f.ctx
	if err := f.SeedSandbox(ctx); err != nil {
		t.Fatal(err)
	}
	methods, err := f.PaymentMethods(ctx, f.actor, f.org)
	if err != nil || len(methods) != 1 {
		t.Fatalf("methods %v %v", methods, err)
	}
	plans, err := f.CatalogPage(ctx, "", "", 100)
	if err != nil || len(plans) != 3 {
		t.Fatalf("catalog %v %v", plans, err)
	}
	version := plans[0].ID
	order, err := f.Quote(ctx, f.actor, f.org, "quote", QuoteInput{Currency: "CNY", ProjectID: f.project, Items: f.items})
	if err != nil {
		t.Fatal(err)
	}
	change := func(policy string) {
		f.exec("UPDATE plan_items SET policy=? WHERE plan_version=UNHEX(?) AND line_no=1", policy, version)
	}
	change(`{"quota":10}`)
	if _, err := f.Place(ctx, f.actor, f.org, "place", order.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("edited offer: %v", err)
	}
	change("{}")
	id, err := f.Place(ctx, f.actor, f.org, "place", order.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Swapping an entitlement kind while preserving price and count must fail.
	f.exec("UPDATE plan_items SET kind='forward' WHERE plan_version=UNHEX(?) AND line_no=1", version)
	checkout := func() (Attempt, error) {
		return New(f.db).CheckoutSandbox(ctx, f.actor, f.org, id, methods[0].ID, "pay")
	}
	if _, err := checkout(); !errors.Is(err, ErrConflict) {
		t.Fatalf("edited grants before payment: %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM payments")
	f.count(0, "SELECT COUNT(*) FROM journal_entries")
	f.count(0, "SELECT COUNT(*) FROM event_outbox")
	f.exec("UPDATE plan_items SET kind='subscription' WHERE plan_version=UNHEX(?) AND line_no=1", version)
	attempt, err := checkout()
	if err != nil || attempt.State != "succeeded" {
		t.Fatalf("sandbox checkout %v %v", attempt, err)
	}
	f.count(1, "SELECT COUNT(*) FROM orders WHERE state='paid'")
	f.count(1, "SELECT COUNT(*) FROM event_outbox WHERE delivered_at IS NULL")
	f.count(0, "SELECT COUNT(*) FROM contracts")
	change(`{"quota":20}`)
	if ok, err := New(f.db).FulfillNext(ctx); !ok || !errors.Is(err, ErrConflict) {
		t.Fatalf("edited grants after payment: %v %v", ok, err)
	}
	f.count(0, "SELECT COUNT(*) FROM entitlements")
	f.count(1, "SELECT COUNT(*) FROM orders WHERE state='paid'")
	change("{}")
	f.exec("UPDATE event_outbox SET due_at=UTC_TIMESTAMP(6)")
	if ok, err := New(f.db).FulfillNext(ctx); !ok || err != nil {
		t.Fatalf("worker restart: %v %v", ok, err)
	}
	replayed, err := checkout()
	if err != nil || attempt != replayed {
		t.Fatalf("checkout retry %v %v", replayed, err)
	}
	f.count(1, "SELECT COUNT(*) FROM journal_entries")
	f.count(2, "SELECT COUNT(*) FROM postings")
	f.count(0, "SELECT SUM(amount_minor) FROM postings")
	f.count(1, "SELECT COUNT(*) FROM event_inbox")
	f.count(1, "SELECT COUNT(*) FROM orders WHERE state='completed'")
	records, err := f.TransactionsPage(ctx, f.actor, f.org, "", 10)
	if err != nil || len(records) != 1 || records[0].OrderID != id || records[0].AmountMinor != "10700" {
		t.Fatalf("statement %v %v", records, err)
	}
	if _, err := time.Parse(time.RFC3339Nano, records[0].PostedAt); err != nil {
		t.Fatal(err)
	}
	payments, err := f.AdminPaymentsPage(ctx, "", 10)
	if err != nil || len(payments) != 1 || payments[0].OrderID != id || payments[0].PostedAt != records[0].PostedAt || payments[0].State != "booked" {
		t.Fatalf("payments %v %v", payments, err)
	}
	contracts, err := f.ContractsPage(ctx, f.actor, f.org, "", 10)
	if err != nil || len(contracts) != 3 {
		t.Fatalf("contracts %v %v", contracts, err)
	}
	valid, err := time.Parse(time.RFC3339Nano, contracts[0].ExpiresAt)
	if err != nil || !valid.After(time.Now()) {
		t.Fatalf("bad expiry: %s", contracts[0].ExpiresAt)
	}
	rights, err := f.RightsPage(ctx, f.actor, f.project, "", 10)
	if err != nil || len(rights) != 5 {
		t.Fatalf("rights %v %v", rights, err)
	}

	// Access to one project grants no visibility of billing or other projects.
	member, other := newID(), newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES (UNHEX(?),'customer',?,1)", member, member+"@example.test")
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'member')", f.org, member)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'other')", other, f.org)
	f.exec("INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'reader')", f.org, f.project, member)
	if _, err := f.RightsPage(ctx, member, other, "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unassigned project: %v", err)
	}
	if _, err := f.TransactionsPage(ctx, member, f.org, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("non-finance transactions: %v", err)
	}
	if _, err := f.ContractsPage(ctx, member, f.org, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("non-finance contracts: %v", err)
	}
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	expired, err := f.RightsPage(ctx, member, f.project, "", 10)
	if err != nil || len(expired) != 5 {
		t.Fatalf("project read %v %v", expired, err)
	}
	for _, r := range expired {
		if r.State != "expired" {
			t.Fatalf("past-due right %v", r)
		}
	}
}
