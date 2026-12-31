package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func TestCDNRouteRegistration(t *testing.T) {
	id := strings.Repeat("0", 32)
	for _, tc := range []struct {
		audience, origin string
		routes           [][2]string
	}{
		{Customer, "https://customer.example.test", [][2]string{
			{"GET", "/api/v1/projects/" + id + "/cdn/sites"},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id},
			{"PATCH", "/api/v1/projects/" + id + "/cdn/sites/" + id},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/domains"},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/verifications"},
			{"PUT", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/origins"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/versions"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/deployment"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/regions"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/analytics"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/access-logs"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/waf"},
			{"PUT", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/waf"},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/releases"},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/rollbacks"},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/prefetches"},
			{"GET", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/steering"},
			{"PUT", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/steering/" + id},
			{"DELETE", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/steering/" + id},
			{"POST", "/api/v1/projects/" + id + "/cdn/sites/" + id + "/steering/" + id + "/reconcile"},
			{"GET", "/api/v1/projects/" + id + "/cdn/waf-policies"},
		}},
		{Staff, "https://staff.example.test", [][2]string{
			{"GET", "/api/v1/admin/cdn/certificates"},
			{"POST", "/api/v1/admin/cdn/certificates"},
			{"GET", "/api/v1/admin/cdn/machines"},
			{"GET", "/api/v1/admin/cdn/clusters"},
			{"PUT", "/api/v1/admin/cdn/pools/" + id + "/cluster"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/clusters"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/clusters/preview"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/clusters/apply"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/clusters/drain"},
			{"GET", "/api/v1/admin/cdn/sites"},
			{"GET", "/api/v1/admin/cdn/sites/" + id},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/cache-jobs"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/prefetches"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/purges"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/rollbacks"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/releases"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/versions"},
			{"PUT", "/api/v1/admin/cdn/sites/" + id + "/waf"},
			{"PUT", "/api/v1/admin/cdn/sites/" + id + "/origins"},
			{"PATCH", "/api/v1/admin/cdn/sites/" + id},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/deployment"},
			{"POST", "/api/v1/admin/cdn/sites"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/domains"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/verifications"},
			{"GET", "/api/v1/admin/cdn/entitlements"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/placement"},
			{"PUT", "/api/v1/admin/cdn/sites/" + id + "/placement"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/replicas"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/replicas"},
			{"POST", "/api/v1/admin/cdn/sites/" + id + "/replicas/publish"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/waf"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/analytics"},
			{"GET", "/api/v1/admin/cdn/sites/" + id + "/access-logs"},
			{"GET", "/api/v1/admin/cdn/pools"},
			{"POST", "/api/v1/admin/cdn/pools"},
			{"GET", "/api/v1/admin/cdn/waf-templates"},
			{"POST", "/api/v1/admin/cdn/waf-templates"},
			{"POST", "/api/v1/admin/cdn/machines/" + id + "/releases"},
			{"GET", "/api/v1/admin/cdn/machines/" + id + "/releases"},
		}},
	} {
		t.Run(tc.audience, func(t *testing.T) {
			h, err := New(Config{Audience: tc.audience, Origin: tc.origin, Key: make([]byte, 32),
				Identity: &identity.Service{}, Commerce: &commerce.Service{}, CDN: cdn.New(nil, nil)})
			if err != nil {
				t.Fatal(err)
			}
			for _, route := range tc.routes {
				body := ""
				if route[0] != "GET" {
					body = "{}"
				}
				r := httptest.NewRequest(route[0], tc.origin+route[1], strings.NewReader(body))
				r.Host = strings.TrimPrefix(tc.origin, "https://")
				if body != "" {
					r.Header.Set("Origin", tc.origin)
					r.Header.Set("Content-Type", "application/json")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 401 {
					t.Errorf("%s %s: got %d, want 401", route[0], route[1], w.Code)
				}
			}
		})
	}
}

func TestCDNAcceptedJobResponse(t *testing.T) {
	s := &server{Config: Config{Key: make([]byte, 32)}}
	mux := http.NewServeMux()
	s.route(mux, "GET /accepted", false, func(*request) (any, error) {
		return accepted(map[string]string{"id": strings.Repeat("a", 32), "state": "running"}), nil
	})
	req := httptest.NewRequest("GET", "https://staff.example.test/accepted", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), `"state":"running"`) {
		t.Fatalf("accepted response = %d %s", w.Code, w.Body.String())
	}
}

type testTXT map[string][]string

func (t testTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	return t[name], nil
}

func cdnTestDB(t *testing.T) *sql.DB {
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
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "edge_http_cdn_" + hex.EncodeToString(suffix[:])
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE " + name) })
	cfg.DBName = name
	cfg.MultiStatements = true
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

func TestCDNCustomerHTTPFlow(t *testing.T) {
	db := cdnTestDB(t)
	ctx := context.Background()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	var code string
	idents := identity.New(db, key, func(_ context.Context, _, purpose, verification string) error {
		if purpose == "register" {
			code = verification
		}
		return nil
	})
	const email = "cdn-owner@example.test"
	const password = "synthetic-cdn-password"
	challengeID, err := idents.Challenge(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := idents.Register(ctx, email, password, challengeID, code)
	if err != nil {
		t.Fatal(err)
	}
	login, err := idents.Login(ctx, Customer, email, password)
	if err != nil {
		t.Fatal(err)
	}
	var org, project string
	if err := db.QueryRowContext(ctx, `SELECT LOWER(HEX(p.org_id)),LOWER(HEX(p.id)) FROM projects p
 JOIN memberships m ON m.org_id=p.org_id WHERE m.user_id=UNHEX(?)`, actor).Scan(&org, &project); err != nil {
		t.Fatal(err)
	}
	right := insertCDNEntitlement(t, db, org, project)

	resolver := testTXT{}
	handler, err := New(Config{Audience: Customer, Origin: "https://customer.example.test",
		Key: key, Identity: idents, Commerce: commerce.New(db), CDN: cdn.New(db, resolver)})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body, csrf, idem, ifMatch string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://customer.example.test"+path, strings.NewReader(body))
		if r.TLS == nil {
			r.TLS = &tls.ConnectionState{}
		}
		r.AddCookie(&http.Cookie{Name: "__Host-portal", Value: login.Token})
		if method != "GET" {
			r.Header.Set("Origin", "https://customer.example.test")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", csrf)
			r.Header.Set("Idempotency-Key", idem)
		}
		if ifMatch != "" {
			r.Header.Set("If-Match", ifMatch)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	base := "/api/v1/projects/" + project + "/cdn/sites"
	body := `{"entitlement_id":"` + right + `","domain":"site.example","origins":[{"scheme":"http","host":"93.184.216.2","host_header":"origin.example","port":18092,"weight":1}]}`
	if w := do("POST", base, strings.Replace(body, "93.184.216.2", "127.0.0.1", 1), login.CSRFToken, "create-site", ""); w.Code != 400 {
		t.Fatalf("loopback create: %d", w.Code)
	}
	w := do("POST", base, body, login.CSRFToken, "create-site", "")
	if w.Code != 200 {
		t.Fatalf("create site: %d %s", w.Code, w.Body.String())
	}
	var created cdn.SiteCreated
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Site.ID == "" || created.Challenge == nil || created.Challenge.Value == "" {
		t.Fatalf("create response: %s (%v)", w.Body.String(), err)
	}
	siteID := created.Site.ID
	if w := do("GET", base+"/"+siteID, "", "", "", ""); w.Code != 200 {
		t.Fatalf("get site: %d %s", w.Code, w.Body.String())
	}
	w = do("PATCH", base+"/"+siteID, `{"label":"Edge Site"}`, login.CSRFToken, "label-site", `"1"`)
	if w.Code != 200 {
		t.Fatalf("patch site: %d %s", w.Code, w.Body.String())
	}
	var receipt map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil || receipt["revision"] != "2" {
		t.Fatalf("patch receipt: %s (%v)", w.Body.String(), err)
	}
	if w := do("PUT", base+"/"+siteID+"/origins", `{"origins":[{"scheme":"http","host":"169.254.169.254","host_header":"origin.example","port":80,"weight":1}]}`, login.CSRFToken, "origins-site", `"2"`); w.Code != 400 {
		t.Fatalf("link-local update: %d", w.Code)
	}
	w = do("PUT", base+"/"+siteID+"/origins", `{"origins":[{"scheme":"https","host":"93.184.216.2","tls_name":"origin.example","host_header":"origin.example","port":443,"weight":2}]}`,
		login.CSRFToken, "origins-site", `"2"`)
	if w.Code != 200 {
		t.Fatalf("put origins: %d %s", w.Code, w.Body.String())
	}
	challenge := created.Challenge
	resolver[challenge.RecordName] = []string{challenge.Value}
	w = do("POST", base+"/"+siteID+"/verifications", `{"claim_id":"`+challenge.ClaimID+`"}`, login.CSRFToken, "verify-site", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("verify: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID, "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"configured"`) {
		t.Fatalf("configured site: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID+"/versions", "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"revision":"3"`) {
		t.Fatalf("versions: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID+"/analytics", "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("analytics: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID+"/access-logs", "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"items"`) {
		t.Fatalf("access records: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID+"/regions", "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("regions: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", "/api/v1/projects/"+project+"/cdn/waf-policies", "", "", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("WAF policies: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", base+"/"+siteID+"/waf", "", "", "", ""); w.Code != 404 {
		t.Fatalf("unbound WAF: %d %s", w.Code, w.Body.String())
	}
	var history struct {
		Items []cdn.Version `json:"items"`
	}
	w = do("GET", base+"/"+siteID+"/versions", "", "", "", "")
	if err := json.Unmarshal(w.Body.Bytes(), &history); err != nil || len(history.Items) != 4 {
		t.Fatalf("version history: %s (%v)", w.Body.String(), err)
	}
	current := history.Items[len(history.Items)-1]
	w = do("POST", base+"/"+siteID+"/releases", `{"revision":"`+current.Revision+`","digest":"`+current.Digest+`"}`,
		login.CSRFToken, "publish-unplaced", "")
	if w.Code != 409 || !strings.Contains(w.Body.String(), `"code":"site_not_placed"`) {
		t.Fatalf("publish unplaced site: %d %s", w.Code, w.Body.String())
	}
	if w := do("PATCH", base+"/"+siteID, `{"label":"Wrong"}`, login.CSRFToken, "stale-site", `"1"`); w.Code != 412 {
		t.Fatalf("stale update: %d %s", w.Code, w.Body.String())
	}
}

func insertCDNEntitlement(t *testing.T, db *sql.DB, org, project string) string {
	t.Helper()
	id := func() string {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw[:])
	}
	product, version, order, item, contract, right := id(), id(), id(), id(), id(), id()
	digest := sha256.Sum256([]byte(order))
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),'CDN','published',0,UTC_TIMESTAMP(6))`, []any{product}},
		{`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, []any{version, product}},
		{`INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'cdn','{}')`, []any{version}},
		{`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'paid',100,'CNY','{}')`, []any{order, org, project, id(), digest[:]}},
		{`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, []any{item, order, project, version}},
		{`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,'active')`, []any{contract, project, item, version}},
		{`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'cdn',1,'active')`, []any{right, project, contract, version}},
	} {
		if _, err := db.Exec(stmt.query, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	return right
}
