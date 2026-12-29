package cdn

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func TestNormalization(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"Example.Test.", "example.test", true},
		{"Bücher.Example", "xn--bcher-kva.example", true},
		{"localhost", "", false},
		{"127.0.0.1", "", false},
		{"*.example.test", "", false},
		{"bad_name.example", "", false},
		{"-bad.example", "", false},
		{strings.Repeat("a", 64) + ".example", "", false},
	} {
		got, err := normalizeDomain(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("normalizeDomain(%q)=(%q,%v), want (%q,ok=%v)", tc.in, got, err, tc.want, tc.ok)
		}
	}
	origins, err := normalizeOrigins([]OriginInput{
		{Scheme: "http", Host: "93.184.216.2", Port: 8080, Weight: 2},
		{Scheme: "https", Host: "2606:2800:220:1::2", HostHeader: "Origin.Example.", TLSName: "Origin.Example.", Port: 443, Weight: 1},
	})
	if err != nil || len(origins) != 2 || origins[0].Host != "93.184.216.2" || origins[1].Host != "2606:2800:220:1::2" || origins[1].HostHeader != "origin.example" || origins[1].TLSName != "origin.example" {
		t.Fatalf("origins: %+v %v", origins, err)
	}
	for _, address := range []string{"localhost", "origin.example", "127.0.0.1", "10.0.0.1", "169.254.169.254",
		"100.100.100.200", "127.1", "::1", "::ffff:127.0.0.1", "fd00::1", "fe80::1%eth0", "2606:2800::1%eth0"} {
		if _, err := normalizeOrigins(append(origin(80), OriginInput{Scheme: "http", Host: address, Port: 81, HostHeader: "origin.example"})); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted unsafe secondary origin %q", address)
		}
	}
	for _, bad := range [][]OriginInput{
		{{Scheme: "http", Host: "93.184.216.2", Port: 80, HostHeader: "localhost"}},
		{{Scheme: "https", Host: "93.184.216.2", Port: 443, TLSName: "metadata.google.internal"}},
		{{Scheme: "ftp", Host: "93.184.216.2", Port: 80}},
		{{Scheme: "http", Host: "93.184.216.2", Port: 0}},
		{{Scheme: "http", Host: "origin.example/private", Port: 80}},
		{{Scheme: "http", Host: "93.184.216.2", Port: 80, TLSName: "origin.example"}},
		{{Scheme: "https", Host: "93.184.216.2", Port: 443}},
		{{Scheme: "https", Host: "93.184.216.2", Port: 443, TLSName: "origin.example"}, {Scheme: "https", Host: "93.184.216.2", Port: 443, TLSName: "origin.example"}},
	} {
		if _, err := normalizeOrigins(bad); err == nil {
			t.Errorf("accepted invalid origins %+v", bad)
		}
	}
}

type fakeResolver struct {
	mu      sync.Mutex
	records map[string][]string
	err     map[string]error
	queries []string
}

func (r *fakeResolver) set(name string, records ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.records == nil {
		r.records = make(map[string][]string)
		r.err = make(map[string]error)
	}
	r.records[name] = records
	delete(r.err, name)
}

func (r *fakeResolver) fail(name string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = make(map[string]error)
	}
	r.err[name] = err
}

func (r *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, name)
	if err := r.err[name]; err != nil {
		return nil, err
	}
	return append([]string(nil), r.records[name]...), nil
}

type fixture struct {
	t          *testing.T
	db         *sql.DB
	svc        *Service
	resolver   *fakeResolver
	ctx        context.Context
	actor      string
	org        string
	project    string
	cdnRight   string
	otherActor string
	otherOrg   string
	otherProj  string
	otherRight string
	reader     string
	staff      string
}

func isolatedDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_CDN_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_CDN_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.User = "root"
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	nameID, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	name := "edge_cdn_" + nameID
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.MultiStatements = true
	cfg.DBName = name
	cfg.ParseTime = true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(context.Background(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	db := isolatedDB(t)
	resolver := &fakeResolver{}
	f := &fixture{t: t, db: db, resolver: resolver, svc: New(db, resolver), ctx: ctx}
	f.actor, f.org, f.project, f.cdnRight = f.tenant(false)
	f.otherActor, f.otherOrg, f.otherProj, f.otherRight = f.tenant(true)
	f.reader, _ = f.addMember(f.org, f.project, "member", "reader")
	f.staff, _ = f.addStaff("cdn")
	return f
}

func (f *fixture) tenant(suffix bool) (actor, org, project, right string) {
	f.t.Helper()
	var err error
	actor, err = newID()
	if err != nil {
		f.t.Fatal(err)
	}
	org, err = newID()
	if err != nil {
		f.t.Fatal(err)
	}
	project, err = newID()
	if err != nil {
		f.t.Fatal(err)
	}
	product, _ := newID()
	version, _ := newID()
	order, _ := newID()
	item, _ := newID()
	contract, _ := newID()
	right, _ = newID()
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, actor, actor+"@example.test")
	f.exec(`INSERT INTO organizations(id,name) VALUES(UNHEX(?),'test')`, org)
	f.exec(`INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')`, project, org)
	f.exec(`INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')`, org, actor)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, org, project, actor)
	f.exec(`INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),'CDN','published',0,UTC_TIMESTAMP(6))`, product)
	f.exec(`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, version, product)
	f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'cdn','{}')`, version)
	f.exec(`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'paid',100,'CNY','{}')`, order, org, project, mustID(f.t), mustDigest())
	f.exec(`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, item, order, project, version)
	f.exec(`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,'active')`, contract, project, item, version)
	f.exec(`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'cdn',1,'active')`, right, project, contract, version)
	_ = suffix
	return
}

func mustID(t *testing.T) string {
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustDigest() []byte {
	d := digestOfSnapshot("", false, nil, nil)
	return d[:]
}

func (f *fixture) addMember(org, project, membershipRole, projectRole string) (string, error) {
	id, err := newID()
	if err != nil {
		return "", err
	}
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, id, id+"@example.test")
	f.exec(`INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),?)`, org, id, membershipRole)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?)`, org, project, id, projectRole)
	return id, nil
}

func (f *fixture) addStaff(role string) (string, error) {
	id, err := newID()
	if err != nil {
		return "", err
	}
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)`, id, id+"@example.test")
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff',?,UNHEX(REPEAT('00',16)))`, mustID(f.t), id, role)
	return id, nil
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatalf("exec %s: %v", query, err)
	}
}

func (f *fixture) count(want int, query string, args ...any) {
	f.t.Helper()
	var got int
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&got); err != nil || got != want {
		f.t.Fatalf("count want %d got %d (%v) for %s", want, got, err, query)
	}
}

func (f *fixture) createSite(key, domain string) SiteCreated {
	f.t.Helper()
	created, err := f.svc.CreateSite(WithRequestID(f.ctx, mustID(f.t)), f.actor, f.project, key, CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: domain,
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return created
}

func TestSiteLifecycleAndVersioning(t *testing.T) {
	f := newFixture(t)
	created := f.createSite("site-1", "Example.Test.")
	site := created.Site
	if site.ID == "" || site.ProjectID != f.project || site.EntitlementID != f.cdnRight || site.Domain != "example.test" ||
		site.State != "pending_domain" || site.Revision != "1" || len(site.Origins) != 1 || created.Challenge == nil ||
		created.Challenge.Value == "" || created.Challenge.RecordType != "TXT" || created.Challenge.RecordName != "_edge-challenge.example.test" {
		t.Fatalf("unexpected create response: %+v %+v", site, created.Challenge)
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_sites WHERE id=UNHEX(?) AND label='' AND enabled=TRUE", site.ID)
	f.count(1, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?) AND revision=1 AND base_rev=0", site.ID)
	f.count(1, "SELECT COUNT(*) FROM origins WHERE version_id=(SELECT config_ref FROM cdn_sites WHERE id=UNHEX(?))", site.ID)
	f.count(1, "SELECT COUNT(*) FROM domain_claims WHERE site_id=UNHEX(?) AND live_slot=1", site.ID)
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.site.create' AND resource_id=UNHEX(?)", site.ID)

	replay, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "site-1", CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: "example.test",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
	})
	if err != nil || replay.Site.ID != site.ID || replay.Challenge != nil {
		t.Fatalf("idempotent create: %+v %v", replay, err)
	}
	if _, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "site-1", CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: "changed.example",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("different request under same key: %v", err)
	}
	if _, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "bad-right", CreateSiteInput{
		EntitlementID: f.otherRight, Domain: "right.example",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign entitlement: %v", err)
	}
	if _, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "duplicate-domain", CreateSiteInput{
		EntitlementID: f.cdnRight, Domain: "example.test",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate domain: %v", err)
	}

	label := "  Production site  "
	change, err := f.svc.UpdateSite(f.ctx, f.actor, f.project, site.ID, "site-update-1", `"1"`, UpdateSiteInput{Label: &label})
	if err != nil || change.Revision != 2 {
		t.Fatalf("update label: %+v %v", change, err)
	}
	if _, err := f.svc.UpdateSite(f.ctx, f.actor, f.project, site.ID, "site-update-2", "1", UpdateSiteInput{Label: &label}); !errors.Is(err, ErrPrecondition) {
		t.Fatalf("stale precondition: %v", err)
	}
	if got, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.ID); err != nil || got.Label != "Production site" || got.Revision != "2" {
		t.Fatalf("updated site: %+v %v", got, err)
	}
	f.count(2, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)
	// Domain changes are copied into every immutable version.
	f.count(2, "SELECT COUNT(*) FROM origins WHERE version_id IN (SELECT id FROM site_versions WHERE site_id=UNHEX(?))", site.ID)

	replayUpdate, err := f.svc.UpdateSite(f.ctx, f.actor, f.project, site.ID, "site-update-1", `"1"`, UpdateSiteInput{Label: &label})
	if err != nil || replayUpdate.Revision != 2 {
		t.Fatalf("update replay: %+v %v", replayUpdate, err)
	}
	f.count(2, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)

	if _, err := f.svc.UpdateOrigins(f.ctx, f.actor, f.project, site.ID, "origin-change-1", "2", []OriginInput{
		{Scheme: "https", Host: "2606:2800:220:1::2", HostHeader: "Origin.Example.", TLSName: "Origin.Example.", Port: 443, Weight: 2},
	}); err != nil {
		t.Fatalf("update origins: %v", err)
	}
	f.count(3, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)
	got, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.ID)
	if err != nil || got.Revision != "3" || len(got.Origins) != 1 || got.Origins[0].Scheme != "https" || got.Origins[0].TLSName != "origin.example" {
		t.Fatalf("updated origins: %+v %v", got, err)
	}
	versions, err := f.svc.VersionsPage(f.ctx, f.actor, f.project, site.ID, "", 2)
	if err != nil || len(versions) != 3 || versions[0].Revision != "1" || versions[2].Revision != "3" {
		t.Fatalf("versions: %+v %v", versions, err)
	}
	tail, err := f.svc.VersionsPage(f.ctx, f.actor, f.project, site.ID, "2", 2)
	if err != nil || len(tail) != 1 || tail[0].Revision != "3" {
		t.Fatalf("version tail: %+v %v", tail, err)
	}
	f.count(2, "SELECT COUNT(*) FROM platform_audit WHERE resource_id=UNHEX(?) AND action IN ('cdn.site.update','cdn.origin.put')", site.ID)

	pages, err := f.svc.SitesPage(f.ctx, f.reader, f.project, "", 1)
	if err != nil || len(pages) != 1 || pages[0].ID != site.ID {
		t.Fatalf("reader page: %+v %v", pages, err)
	}
	if _, err := f.svc.UpdateSite(f.ctx, f.reader, f.project, site.ID, "reader-update", "3", UpdateSiteInput{Enabled: nil}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reader invalid update: %v", err)
	}
	disabled := false
	if _, err := f.svc.UpdateSite(f.ctx, f.reader, f.project, site.ID, "reader-update", "3", UpdateSiteInput{Enabled: &disabled}); !errors.Is(err, ErrDenied) {
		t.Fatalf("reader write: %v", err)
	}
	if _, err := f.svc.GetSite(f.ctx, f.otherActor, f.project, site.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant read: %v", err)
	}
}

func TestDomainChallengeAndVerification(t *testing.T) {
	f := newFixture(t)
	created := f.createSite("domain-site", "verify.example")
	site := created.Site
	initial := created.Challenge
	if initial == nil {
		t.Fatal("missing challenge")
	}
	f.resolver.set(recordName("verify.example"), "wrong")
	pending, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, site.ID, initial.ClaimID)
	if err != nil || pending.Verified || pending.State != "pending" {
		t.Fatalf("pending verification: %+v %v", pending, err)
	}
	if len(f.resolver.queries) != 1 || f.resolver.queries[0] != "_edge-challenge.verify.example" {
		t.Fatalf("resolver query: %+v", f.resolver.queries)
	}
	f.count(0, "SELECT COUNT(*) FROM domain_claims WHERE verified_at IS NOT NULL")
	f.count(1, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)

	f.resolver.set(recordName("verify.example"), `"`+initial.Value+`"`)
	verified, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, site.ID, initial.ClaimID)
	if err != nil || !verified.Verified || verified.State != "verified" {
		t.Fatalf("verification: %+v %v", verified, err)
	}
	got, err := f.svc.GetSite(f.ctx, f.actor, f.project, site.ID)
	if err != nil || got.State != "configured" || got.Revision != "2" || !got.Domains[0].Verified {
		t.Fatalf("verified site: %+v %v", got, err)
	}
	f.count(2, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='cdn.domain.verify' AND resource_id=UNHEX(?)", site.ID)
	again, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, site.ID, initial.ClaimID)
	if err != nil || !again.Verified {
		t.Fatalf("verified replay: %+v %v", again, err)
	}
	f.count(2, "SELECT COUNT(*) FROM site_versions WHERE site_id=UNHEX(?)", site.ID)

	if _, err := f.svc.AddDomain(f.ctx, f.actor, f.project, site.ID, "other-domain", "second.example"); err != nil {
		t.Fatalf("add domain: %v", err)
	}
	rows, err := f.db.QueryContext(f.ctx, "SELECT result_ref FROM idempotency_keys WHERE action_key='cdn.domain.add'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil || len(raw) != 16 {
			t.Fatalf("challenge leaked into idempotency data: %x %v", raw, err)
		}
	}

	// A second tenant cannot take a live reservation.
	if _, err := f.svc.CreateSite(f.ctx, f.otherActor, f.otherProj, "steal-domain", CreateSiteInput{
		EntitlementID: f.otherRight, Domain: "second.example",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18093, Weight: 1}},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stolen live domain: %v", err)
	}
}

func TestExpiredClaimAndPoolAdministration(t *testing.T) {
	f := newFixture(t)
	created := f.createSite("expired-site", "expire.example")
	f.exec("UPDATE domain_claims SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 MINUTE WHERE id=UNHEX(?)", created.Challenge.ClaimID)
	got, err := f.svc.VerifyDomain(f.ctx, f.actor, f.project, created.Site.ID, created.Challenge.ClaimID)
	if err != nil || got.Verified || got.State != "expired" {
		t.Fatalf("expired verification: %+v %v", got, err)
	}
	f.count(1, "SELECT COUNT(*) FROM domain_claims WHERE id=UNHEX(?) AND released_at IS NOT NULL", created.Challenge.ClaimID)
	replacement, err := f.svc.CreateSite(f.ctx, f.otherActor, f.otherProj, "replacement", CreateSiteInput{
		EntitlementID: f.otherRight, Domain: "expire.example",
		Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18094, Weight: 1}},
	})
	if err != nil || replacement.Site.Domain != "expire.example" {
		t.Fatalf("replacement claim: %+v %v", replacement, err)
	}

	pool, err := f.svc.CreatePool(f.ctx, f.staff, "pool-1", "  edge-cn  ", "cn-east")
	if err != nil || pool.ID == "" || pool.Name != "edge-cn" || pool.Region != "cn-east" {
		t.Fatalf("create pool: %+v %v", pool, err)
	}
	replay, err := f.svc.CreatePool(f.ctx, f.staff, "pool-1", "edge-cn", "cn-east")
	if err != nil || replay.ID != pool.ID {
		t.Fatalf("pool replay: %+v %v", replay, err)
	}
	if _, err := f.svc.CreatePool(f.ctx, f.staff, "pool-2", "edge-cn", "cn-east"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate pool: %v", err)
	}
	if _, err := f.svc.CreatePool(f.ctx, f.actor, "pool-user", "x", "y"); !errors.Is(err, ErrDenied) {
		t.Fatalf("customer pool create: %v", err)
	}
	f.exec(`INSERT INTO machine_pools(id,name,region,allowed_modules,constraints_json)
 VALUES(UNHEX(?),'proxy','cn-east','["proxy"]','{}')`, mustID(t))
	pools, err := f.svc.AdminPoolsPage(f.ctx, f.staff, "", 10)
	if err != nil || len(pools) != 1 || pools[0].ID != pool.ID {
		t.Fatalf("pools page: %+v %v", pools, err)
	}
	sites, err := f.svc.AdminSitesPage(f.ctx, f.staff, "", 10)
	if err != nil || len(sites) != 2 {
		t.Fatalf("admin sites: %+v %v", sites, err)
	}
	if _, err := f.svc.AdminSitesPage(f.ctx, f.actor, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("customer admin sites: %v", err)
	}
}

func TestConcurrentSiteCreation(t *testing.T) {
	f := newFixture(t)
	const n = 6
	ids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			created, err := f.svc.CreateSite(f.ctx, f.actor, f.project, "same-key", CreateSiteInput{
				EntitlementID: f.cdnRight, Domain: "concurrent.example",
				Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
			})
			ids[i], errs[i] = created.Site.ID, err
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil || ids[i] == "" || ids[i] != ids[0] {
			t.Fatalf("same key goroutine %d: id=%q err=%v", i, ids[i], errs[i])
		}
	}
	f.count(1, "SELECT COUNT(*) FROM cdn_sites WHERE project_id=UNHEX(?)", f.project)
	f.count(1, "SELECT COUNT(*) FROM domain_claims WHERE canonical_name='concurrent.example' AND live_slot=1")

	results := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, results[0] = f.svc.CreateSite(f.ctx, f.actor, f.project, "tenant-one", CreateSiteInput{
			EntitlementID: f.cdnRight, Domain: "race.example",
			Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18092, Weight: 1}},
		})
	}()
	go func() {
		defer wg.Done()
		_, results[1] = f.svc.CreateSite(f.ctx, f.otherActor, f.otherProj, "tenant-two", CreateSiteInput{
			EntitlementID: f.otherRight, Domain: "race.example",
			Origins: []OriginInput{{Scheme: "http", Host: "93.184.216.2", Port: 18093, Weight: 1}},
		})
	}()
	wg.Wait()
	successes, conflicts := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected race error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("domain claim race: successes=%d conflicts=%d", successes, conflicts)
	}
}
