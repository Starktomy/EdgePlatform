package commerce

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

// Tests require explicit opt-in and only write to a database created by this test.
func isolatedDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_COMMERCE_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_COMMERCE_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.User = "root"
	cfg.Timeout = 3 * time.Second
	admin, e := sql.Open("mysql", cfg.FormatDSN())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { admin.Close() })
	name := "edge_commerce_" + newID()
	if _, e := admin.Exec("CREATE DATABASE " + name); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := admin.Exec("DROP DATABASE " + name); e != nil {
			t.Error(e)
		}
	})
	cfg.MultiStatements = true
	cfg.DBName = name
	cfg.ParseTime = true
	db, e := sql.Open("mysql", cfg.FormatDSN())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	if e = migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); e != nil {
		t.Fatal(e)
	}
	return db
}

func TestCommerceTransactions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db := isolatedDB(t)
	db.SetMaxOpenConns(8)
	run := func(q string, args ...any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	s := New(db)
	for range 2 {
		if e := s.SeedCatalog(ctx); e != nil {
			t.Fatal(e)
		}
	}
	plans, e := s.CatalogPage(ctx, "", "", 100)
	if e != nil || len(plans) != 3 {
		t.Fatalf("plans %v %v", plans, e)
	}
	makeTenant := func() (string, string, string) {
		user, org, project := newID(), newID(), newID()
		run("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES (UNHEX(?),'customer',?,1)", user, user+"@example.test")
		run("INSERT INTO organizations(id,name) VALUES (UNHEX(?),'test')", org)
		run("INSERT INTO projects(id,org_id,name) VALUES (UNHEX(?),UNHEX(?),'default')", project, org)
		run("INSERT INTO memberships(org_id,user_id,role_key) VALUES (UNHEX(?),UNHEX(?),'owner')", org, user)
		return user, org, project
	}
	user, org, project := makeTenant()
	other, org2, project2 := makeTenant()
	requestID := newID()
	ctx = WithRequestID(ctx, requestID)
	orgs, e := s.OrganizationsPage(ctx, user, "", "", 100)
	if e != nil || len(orgs) != 1 || orgs[0].ID != org {
		t.Fatalf("organizations %+v %v", orgs, e)
	}
	ps, e := s.ProjectsPage(ctx, user, org, "", "", 100)
	if e != nil || len(ps) != 1 || ps[0].ID != project {
		t.Fatalf("projects %+v %v", ps, e)
	}
	if _, e := s.ProjectsPage(ctx, user, org2, "", "", 100); !errors.Is(e, ErrDenied) {
		t.Errorf("cross org: %v", e)
	}
	in := QuoteInput{ProjectID: project, Currency: "CNY", Items: []QuoteItem{
		{PriceID: plans[0].Prices[0].ID, Quantity: 2},
		{PriceID: plans[1].Prices[0].ID, Quantity: 1},
	}}
	// All callers share the idempotency key. Exactly one quote and one pending order.
	const concurrency = 6
	var qids, oids [concurrency]string
	var wg sync.WaitGroup
	for i := range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q, e := s.Quote(ctx, user, org, "quote", in)
			if e != nil || q.AmountMinor != "10700" || len(q.Breakdown) != 2 {
				t.Errorf("quote %+v %v", q, e)
				return
			}
			qids[i] = q.ID
			o, e := s.Place(ctx, user, org, "order", q.ID)
			if e != nil {
				t.Errorf("place %v", e)
				return
			}
			oids[i] = o
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	for i := range concurrency {
		if oids[i] != oids[0] || qids[i] != qids[0] {
			t.Fatalf("unexpected duplicate %v %v", oids, qids)
		}
	}
	var qty, amount int
	if e := db.QueryRowContext(ctx, "SELECT COUNT(*), SUM(amount_minor) FROM order_items WHERE order_id=UNHEX(?)", oids[0]).Scan(&qty, &amount); e != nil || qty != 3 || amount != 10700 {
		t.Fatalf("lines %d sum %d error %v", qty, amount, e)
	}
	var auditCount int
	if e := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM platform_audit
 WHERE request_id=UNHEX(?) AND resource_id=UNHEX(?) AND action='order.placed'`, requestID, oids[0]).Scan(&auditCount); e != nil || auditCount != 1 {
		t.Fatalf("audit request count %d error %v", auditCount, e)
	}
	if _, e := s.Place(ctx, user, org, "other-key", qids[0]); !errors.Is(e, ErrConflict) {
		t.Errorf("quote already used: %v", e)
	}
	if _, e := s.Place(ctx, user, org, "order", newID()); !errors.Is(e, ErrConflict) {
		t.Errorf("order key reused: %v", e)
	}
	run("UPDATE quotes SET snapshot=CONCAT(' ',snapshot,' ') WHERE id=UNHEX(?)", qids[0])
	if q, e := s.Quote(ctx, user, org, "quote", in); e != nil || q.ID != qids[0] {
		t.Errorf("reformatted JSON: %+v %v", q, e)
	}
	run("UPDATE quotes SET snapshot=JSON_SET(snapshot,'$.lines[0].quantity',7) WHERE id=UNHEX(?)", qids[0])
	if _, e := s.Quote(ctx, user, org, "quote", in); !errors.Is(e, ErrConflict) {
		t.Errorf("altered JSON: %v", e)
	}
	modified := in
	modified.Items = in.Items[:1]
	if _, e := s.Quote(ctx, user, org, "quote", modified); !errors.Is(e, ErrConflict) {
		t.Errorf("quote key reused: %v", e)
	}
	modified.ProjectID = project2
	if _, e := s.Quote(ctx, user, org, "wrong-project", modified); !errors.Is(e, ErrNotFound) {
		t.Errorf("wrong project: %v", e)
	}
	if _, e := s.Detail(ctx, other, org2, oids[0]); !errors.Is(e, ErrNotFound) {
		t.Errorf("cross org detail: %v", e)
	}
	if _, e := s.OrdersPage(ctx, other, org, "", 10); !errors.Is(e, ErrDenied) {
		t.Errorf("cross org list: %v", e)
	}
	own, e := s.OrdersPage(ctx, user, org, "", 10)
	if e != nil || len(own) != 1 || own[0].AmountMinor != "10700" || own[0].State != "pending" {
		t.Fatalf("orders %+v %v", own, e)
	}
	staff, e := s.AdminOrdersPage(ctx, "", 10)
	if e != nil || len(staff) != 1 || staff[0] != own[0] {
		t.Errorf("staff orders %+v %v", staff, e)
	}
	for _, tenant := range []struct {
		user, org, project string
		count              int
	}{{user, org, project, 4}, {other, org2, project2, 2}} {
		for range tenant.count {
			cart := in
			cart.ProjectID = tenant.project
			q, e := s.Quote(ctx, tenant.user, tenant.org, newID(), cart)
			if e != nil {
				t.Fatal(e)
			}
			if _, e := s.Place(ctx, tenant.user, tenant.org, newID(), q.ID); e != nil {
				t.Fatal(e)
			}
		}
	}
	own, e = s.OrdersPage(ctx, user, org, "", 10)
	if e != nil || len(own) != 5 {
		t.Fatalf("tenant orders %+v %v", own, e)
	}
	staff, e = s.AdminOrdersPage(ctx, "", 10)
	if e != nil || len(staff) != 7 {
		t.Fatalf("all orders %+v %v", staff, e)
	}
	checkPages := func(want []Order, fetch func(string, int) ([]Order, error)) {
		t.Helper()
		const size = 2
		var after string
		for {
			page, e := fetch(after, size)
			if e != nil || !slices.Equal(page, want[:min(size+1, len(want))]) {
				t.Fatalf("page after %q: %+v, remaining %+v, error %v", after, page, want, e)
			}
			if len(want) == 0 {
				break
			}
			n := min(size, len(want))
			after, want = page[n-1].ID, want[n:]
		}
	}
	checkPages(own, func(after string, limit int) ([]Order, error) {
		return s.OrdersPage(ctx, user, org, after, limit)
	})
	checkPages(staff, func(after string, limit int) ([]Order, error) {
		return s.AdminOrdersPage(ctx, after, limit)
	})
	if _, e := s.OrdersPage(ctx, other, org, own[0].ID, 100); !errors.Is(e, ErrDenied) {
		t.Errorf("cross org page: %v", e)
	}
	stale, e := s.Quote(ctx, user, org, "expires", in)
	if e != nil {
		t.Fatal(e)
	}
	run("UPDATE quotes SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 MINUTE WHERE id=UNHEX(?)", stale.ID)
	if _, e := s.Place(ctx, user, org, "stale", stale.ID); !errors.Is(e, ErrExpired) {
		t.Errorf("expired quote: %v", e)
	}
	changed, e := s.Quote(ctx, user, org, "price-changed", in)
	if e != nil {
		t.Fatal(e)
	}
	run("UPDATE prices SET amount_minor=1 WHERE id=UNHEX(?)", in.Items[0].PriceID)
	if _, e := s.Place(ctx, user, org, "changed", changed.ID); !errors.Is(e, ErrExpired) {
		t.Errorf("stale pricing: %v", e)
	}
	run("UPDATE products SET state='hidden'")
	if _, e := s.Quote(ctx, user, org, "hidden", in); !errors.Is(e, ErrNotFound) {
		t.Errorf("unpublished: %v", e)
	}
	if id, e := s.Place(ctx, user, org, "order", qids[0]); e != nil || id != oids[0] {
		t.Errorf("order replay: %s %v", id, e)
	}
	run("UPDATE memberships SET role_key='viewer' WHERE user_id=UNHEX(?)", user)
	if _, e := s.Place(ctx, user, org, "order", qids[0]); !errors.Is(e, ErrDenied) {
		t.Errorf("stale permission: %v", e)
	}
}

func TestDirectoryKeysetsAndLiteralNameSearch(t *testing.T) {
	f := newFulfillmentFixture(t)
	for range 3 {
		org := newID()
		f.exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'Team_%')", org)
		f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'viewer')", org, f.actor)
	}
	first, err := f.OrganizationsPage(f.ctx, f.actor, "team_%", "", 1)
	if err != nil || len(first) != 2 {
		t.Fatalf("org page %+v: %v", first, err)
	}
	second, err := f.OrganizationsPage(f.ctx, f.actor, "team_%", first[0].ID, 1)
	if err != nil || len(second) != 2 || second[0].ID != first[1].ID || second[1].ID <= second[0].ID {
		t.Fatalf("org tie break %+v: %v", second, err)
	}
	for _, name := range []string{"Queue_1", "Queue_2", "QueueX3"} {
		f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),?)", newID(), f.org, name)
	}
	projects, err := f.ProjectsPage(f.ctx, f.actor, f.org, "queue_", "", 1)
	if err != nil || len(projects) != 2 || projects[0].Name != "Queue_1" {
		t.Fatalf("projects %+v: %v", projects, err)
	}
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'Queue_0')", newID(), f.org)
	next, err := f.ProjectsPage(f.ctx, f.actor, f.org, "queue_", projects[0].ID, 1)
	if err != nil || len(next) != 1 || next[0] != projects[1] {
		t.Fatalf("shifted projects %+v: %v", next, err)
	}
	plans, err := f.CatalogPage(f.ctx, "", "", 1)
	if err != nil || len(plans) != 2 || len(plans[0].Products) != 2 || len(plans[0].Prices) == 0 {
		t.Fatalf("incomplete catalog %+v: %v", plans, err)
	}
	more, err := f.CatalogPage(f.ctx, "", plans[0].ID, 1)
	if err != nil || len(more) != 2 || more[0].ID != plans[1].ID {
		t.Fatalf("catalog keyset %+v: %v", more, err)
	}
	filtered, err := f.CatalogPage(f.ctx, plans[1].Name, "", 2)
	if err != nil || len(filtered) != 1 || filtered[0].ID != plans[1].ID {
		t.Fatalf("catalog search %+v: %v", filtered, err)
	}
	if _, err := f.CatalogPage(f.ctx, "bad\nsearch", "", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid search: %v", err)
	}
}
