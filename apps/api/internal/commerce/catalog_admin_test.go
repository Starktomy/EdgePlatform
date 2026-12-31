package commerce

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestCatalogAdministration(t *testing.T) {
	f := newFulfillmentFixture(t)
	ctx := f.ctx
	operator := func() string {
		id := newID()
		f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", id, id+"@example.test")
		f.exec("INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','catalog',UNHEX(REPEAT('00',16)))", newID(), id)
		return id
	}
	a, b := operator(), operator()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	_, err := f.ProductsPage(ctx, f.actor, "", 10)
	expect(err, ErrDenied)
	input := ProductInput{Name: "Edge Plus", SortOrder: 20}
	_, err = f.CreateProduct(ctx, f.actor, "new", input)
	expect(err, ErrDenied)
	_, err = f.CreateProduct(ctx, a, "new", ProductInput{Name: "\tbad"})
	expect(err, ErrInvalid)
	type outcome struct {
		id  string
		err error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() { id, err := New(f.db).CreateProduct(ctx, a, "new", input); results <- outcome{id, err} }()
	}
	one, two := <-results, <-results
	check(one.err)
	check(two.err)
	product := one.id
	if !validID(product) || product != two.id {
		t.Fatal("replayed create returned a different product")
	}
	_, err = f.CreateProduct(ctx, a, "new", ProductInput{Name: "Change"})
	expect(err, ErrConflict)
	page, err := f.ProductsPage(ctx, a, "", 2)
	check(err)
	if len(page) != 3 {
		t.Fatal("missing page lookahead")
	}
	second, err := f.ProductsPage(ctx, b, page[1].ID, 2)
	check(err)
	if len(second) != 2 || second[0].ID != page[2].ID {
		t.Fatal("directory cursor does not resume at the next product")
	}
	plan := VersionInput{Products: []string{"subscription", "forward", "cdn"}, AmountMinor: "1999", Summary: "三项服务"}
	for _, bad := range []VersionInput{
		{Products: []string{"bgp"}, AmountMinor: "1"},
		{Products: []string{"cdn", "cdn"}, AmountMinor: "1"},
		{Products: []string{"forward"}, AmountMinor: "01"},
		{Products: []string{"cdn"}, AmountMinor: "0"},
		{Products: []string{"cdn"}, AmountMinor: "9223372036854775808"},
		{Products: []string{"cdn"}, AmountMinor: "100", Summary: strings.Repeat("字", 513)},
	} {
		_, err = f.CreateVersion(ctx, a, newID(), product, 1, bad)
		expect(err, ErrInvalid)
	}
	for _, staff := range []string{a, b} {
		go func() {
			id, err := New(f.db).CreateVersion(ctx, staff, "first", product, 1, plan)
			results <- outcome{id, err}
		}()
	}
	one, two = <-results, <-results
	if one.err != nil {
		one, two = two, one
	}
	check(one.err)
	expect(two.err, ErrCatalogRevision)
	version := one.id
	versions, err := f.VersionsPage(ctx, b, product, "", 10)
	check(err)
	if len(versions) != 1 || versions[0].Published || versions[0].ID != version || versions[0].Summary != plan.Summary ||
		!slices.Equal(versions[0].Products, plan.Products) {
		t.Fatal("draft changed while reading version details")
	}
	plans, err := f.CatalogPage(ctx, "", "", 100)
	check(err)
	if len(plans) != 3 {
		t.Fatal("draft visible to customers")
	}
	firstPrice := versions[0].Prices[0].ID
	quote := func() (Quote, error) {
		return f.Quote(ctx, f.actor, f.org, newID(), QuoteInput{ProjectID: f.project, Currency: "CNY", Items: []QuoteItem{{PriceID: firstPrice, Quantity: 1}}})
	}
	_, err = quote()
	expect(err, ErrNotFound)
	publish := func(id string, rev uint64, key, action string) error {
		_, err := f.PublishVersion(ctx, a, key, product, rev, PublicationInput{VersionID: id, Action: action})
		return err
	}
	expect(publish(plans[0].ID, 2, "foreign", "publish"), ErrNotFound)
	check(publish(version, 2, "publish-1", "publish"))
	check(publish(version, 2, "publish-1", "publish"))
	plans, err = f.CatalogPage(ctx, "", "", 100)
	check(err)
	if len(plans) != 4 || plans[3].ID != version || plans[3].Prices[0].AmountMinor != "1999" || plans[3].Summary != "三项服务" {
		t.Fatal("publication not reflected in catalog")
	}
	check(f.SeedSandbox(ctx))
	methods, err := f.PaymentMethods(ctx, f.actor, f.org)
	check(err)
	q, err := quote()
	check(err)
	order, err := f.Place(ctx, f.actor, f.org, newID(), q.ID)
	check(err)
	stale, err := quote()
	check(err)
	plan.AmountMinor = "3000"
	latest, err := f.CreateVersion(ctx, b, "next", product, 3, plan)
	check(err)
	check(publish(latest, 4, "publish-2", "publish"))
	expect(publish(version, 4, "stale-hide", "hide"), ErrCatalogRevision)
	expect(publish(version, 5, "wrong-hide", "hide"), ErrConflict)
	versions, err = f.VersionsPage(ctx, a, product, "", 1)
	check(err)
	if len(versions) != 2 || !versions[0].Published || versions[1].Published {
		t.Fatal("expected one live version")
	}
	old, err := f.VersionsPage(ctx, a, product, versions[0].Revision, 1)
	check(err)
	if len(old) != 1 || old[0].ID != version {
		t.Fatal("version pagination skipped prior version")
	}
	_, err = f.Place(ctx, f.actor, f.org, newID(), stale.ID)
	expect(err, ErrExpired)
	_, err = quote()
	expect(err, ErrNotFound)
	// An already placed order remains payable at its quoted amount.
	_, err = f.CheckoutSandbox(ctx, f.actor, f.org, order, methods[0].ID, "pay")
	check(err)
	f.process(true)
	contracts, err := f.ContractsPage(ctx, f.actor, f.org, "", 10)
	check(err)
	if len(contracts) != 1 || contracts[0].PlanVersion != version || contracts[0].PlanName != input.Name || contracts[0].RenewalAmountMinor != "1999" {
		t.Fatal("existing contract changed")
	}
	f.count(3, "SELECT COUNT(*) FROM entitlements WHERE state='active' AND plan_version=UNHEX(?)", version)
	check(publish(latest, 5, "hide", "hide"))
	plans, err = f.CatalogPage(ctx, "", "", 100)
	check(err)
	if len(plans) != 3 {
		t.Fatal("hidden product still for sale")
	}
	_, err = f.RenewContractQuote(ctx, f.actor, f.org, contracts[0].ID, newID(), versions[0].Prices[0].ID)
	expect(err, ErrConflict)
	q, err = f.RenewContractQuote(ctx, f.actor, f.org, contracts[0].ID, newID(), firstPrice)
	check(err)
	if q.AmountMinor != "1999" {
		t.Fatal("changed renewal price")
	}
	_, err = f.Place(ctx, f.actor, f.org, newID(), q.ID)
	check(err)
	check(publish(version, 6, "rollback", "publish"))
	if q, err = quote(); err != nil || q.AmountMinor != "1999" {
		t.Fatal("old version not restored")
	}
	f.count(7, "SELECT COUNT(*) FROM platform_audit WHERE action LIKE 'catalog.%'")
	f.count(1, "SELECT COUNT(*) FROM catalog_publications WHERE plan_version=UNHEX(?) AND ends_at IS NULL", version)
	f.exec("UPDATE staff_roles SET valid_until=UTC_TIMESTAMP(6) WHERE identity_id=UNHEX(?)", a)
	expect(publish(version, 6, "rollback", "publish"), ErrDenied)
}
