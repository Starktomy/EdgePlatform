package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/identity"
	"edge.local/platform/apps/api/internal/migrations"
	"edge.local/platform/apps/api/internal/provision"
	"github.com/go-sql-driver/mysql"
)

func proxyHTTPID(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func proxyHTTPDigest() []byte {
	sum := sha256.Sum256([]byte("proxy-http-test"))
	return sum[:]
}

func proxyHTTPDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User = "unix", socket, "root"
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "edge_http_proxy_" + proxyHTTPID(t)[:12]
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName, cfg.MultiStatements, cfg.ParseTime = name, true, true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

func proxyHTTPExec(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("exec %s: %v", query, err)
	}
}

func TestProxyProvisioningAdminHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db := proxyHTTPDB(t)
	platform := provision.PlatformScopeID
	proxyHTTPExec(t, ctx, db, `INSERT INTO organizations(id,name) VALUES(UNHEX(?),'platform')`, platform)

	const email = "proxy@example.test"
	const password = "proxy-test-password"
	codes := make(map[string]string)
	ident := identity.New(db, bytes.Repeat([]byte{0x21}, 32), func(_ context.Context, destination, purpose, code string) error {
		codes[destination+":"+purpose] = code
		return nil
	})
	if err := ident.ProvisionStaff(ctx, email, password, "proxy", true); err != nil {
		t.Fatal(err)
	}
	login, err := ident.Login(ctx, "staff", email, password)
	if err != nil {
		t.Fatal(err)
	}
	session, err := ident.VerifyStaff(ctx, login.ChallengeID, codes[email+":staff_mfa"])
	if err != nil {
		t.Fatal(err)
	}

	project, product, version := proxyHTTPID(t), proxyHTTPID(t), proxyHTTPID(t)
	order, item, contract, entitlement := proxyHTTPID(t), proxyHTTPID(t), proxyHTTPID(t), proxyHTTPID(t)
	proxyHTTPExec(t, ctx, db, `INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?), 'default')`, project, platform)
	proxyHTTPExec(t, ctx, db, `INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),'proxy','published',0,UTC_TIMESTAMP(6))`, product)
	proxyHTTPExec(t, ctx, db, `INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, version, product)
	proxyHTTPExec(t, ctx, db, `INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'subscription','{}')`, version)
	proxyHTTPExec(t, ctx, db, `INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'paid',100,'CNY','{}')`, order, platform, project, proxyHTTPID(t), proxyHTTPDigest())
	proxyHTTPExec(t, ctx, db, `INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, item, order, project, version)
	proxyHTTPExec(t, ctx, db, `INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 DAY,'active')`, contract, project, item, version)
	proxyHTTPExec(t, ctx, db, `INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'subscription',1,'active')`, entitlement, project, contract, version)

	machine := proxyHTTPID(t)
	proxyHTTPExec(t, ctx, db, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'proxy-node','local','enrolled',1,'["singbox_v1"]')`, machine, platform)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certDigest := sha256.Sum256(der)
	proxyHTTPExec(t, ctx, db, `INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,?,?,?,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, certDigest[:], machine, proxyHTTPDigest(), der,
		mustHex(proxyHTTPID(t)), proxyHTTPDigest())

	prov, err := provision.New(db, bytes.Repeat([]byte{0x44}, 32))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	handler, err := New(Config{
		Audience: Staff, Origin: srv.URL, Identity: ident, Commerce: commerce.New(db),
		Provision: prov, Key: bytes.Repeat([]byte{0x33}, 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = handler

	request := func(method, path string, body any, key string) (int, map[string]any) {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "__Host-console", Value: session.Token})
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("Cookie", "__Host-console="+session.Token)
		if method != "GET" {
			if method == "PUT" {
				req.Header.Set("If-Match", `"1"`)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("X-CSRF-Token", session.CSRFToken)
		}
		reply, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer reply.Body.Close()
		out := map[string]any{}
		if err := json.NewDecoder(reply.Body).Decode(&out); err != nil {
			t.Fatalf("%s %s decode: %v", method, path, err)
		}
		return reply.StatusCode, out
	}

	financeID := proxyHTTPID(t)
	financeToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x71}, 32))
	mac := hmac.New(sha256.New, bytes.Repeat([]byte{0x21}, 32))
	mac.Write([]byte("login-session\x00staff\x00" + financeToken))
	financeDigest := mac.Sum(nil)
	proxyHTTPExec(t, ctx, db, `INSERT INTO identities(id,audience,email_key,auth_epoch,state)
 VALUES(UNHEX(?),'staff',?,1,'active')`, financeID, financeID+"@example.test")
	proxyHTTPExec(t, ctx, db, `INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','finance',UNHEX('00000000000000000000000000000000'))`, proxyHTTPID(t), financeID)
	proxyHTTPExec(t, ctx, db, `INSERT INTO login_sessions(id,identity_id,audience,token_digest,auth_epoch,last_seen_at,expires_at)
 VALUES(UNHEX(?),UNHEX(?),'staff',?,1,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`,
		proxyHTTPID(t), financeID, financeDigest[:])
	forbiddenReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/admin/proxy/services", nil)
	if err != nil {
		t.Fatal(err)
	}
	forbiddenReq.Header.Set("Cookie", "__Host-console="+financeToken)
	forbiddenReply, err := srv.Client().Do(forbiddenReq)
	if err != nil {
		t.Fatal(err)
	}
	forbiddenReply.Body.Close()
	if forbiddenReply.StatusCode != http.StatusForbidden {
		t.Fatalf("non-proxy role status = %d", forbiddenReply.StatusCode)
	}

	status, list := request("GET", "/api/v1/admin/proxy/services", nil, "")
	if status != 200 || len(list["items"].([]any)) != 0 {
		t.Fatalf("services list %d %v", status, list)
	}
	status, created := request("POST", "/api/v1/admin/proxy/services", map[string]any{
		"name": "vless-primary", "protocol": "vless", "min_ready": 1, "template_id": proxyHTTPID(t),
		"link_transport": "tcp", "security_mode": "none",
	}, "service-1")
	if status != 200 || created["resource_id"] == "" {
		t.Fatalf("service create %d %v", status, created)
	}
	serviceID := created["resource_id"].(string)
	status, endpoint := request("POST", "/api/v1/admin/proxy/endpoints", map[string]any{
		"service_id": serviceID, "host": "127.0.0.1", "port": 443, "machine_id": machine,
		"listen_address": "127.0.0.1", "listen_port": 18443, "weight": 1,
	}, "endpoint-1")
	if status != 200 || endpoint["resource_id"] == "" {
		t.Fatalf("endpoint create %d %v", status, endpoint)
	}
	endpointID := endpoint["resource_id"].(string)
	status, endpoints := request("GET", "/api/v1/admin/proxy/endpoints", nil, "")
	if status != 200 || len(endpoints["items"].([]any)) != 1 {
		t.Fatalf("endpoints list %d %v", status, endpoints)
	}
	status, nodes := request("GET", "/api/v1/admin/proxy/nodes?machine_id="+machine, nil, "")
	if status != 200 || len(nodes["items"].([]any)) != 1 {
		t.Fatalf("nodes %d %v", status, nodes)
	}
	nodeID := nodes["items"].([]any)[0].(map[string]any)["id"].(string)
	edit := map[string]any{"name": "new-name", "listen_port": 18443, "weight": 2, "enabled": true, "endpoint_revision": "1", "aliases": []any{}}
	status, updated := request("PUT", "/api/v1/admin/proxy/nodes/"+nodeID, edit, "node-edit")
	if status != 200 || updated["resource_id"] != nodeID {
		t.Fatalf("edit %d %v", status, updated)
	}
	status, _ = request("PUT", "/api/v1/admin/proxy/nodes/"+nodeID, edit, "node-stale")
	if status != 412 {
		t.Fatalf("stale %d", status)
	}
	status, _ = request("POST", "/api/v1/admin/proxy/nodes/"+nodeID+"/migrations", map[string]any{"action": "switch", "revision": "2", "endpoint_revision": "1"}, "unconfirmed")
	if status != 400 {
		t.Fatalf("unconfirmed %d", status)
	}
	status, group := request("POST", "/api/v1/admin/proxy/groups", map[string]any{
		"name": "global", "region": "local", "endpoint_ids": []string{endpointID},
	}, "group-1")
	if status != 200 {
		t.Fatalf("group create %d %v", status, group)
	}
	groupID := group["resource_id"].(string)
	status, groups := request("GET", "/api/v1/admin/proxy/groups", nil, "")
	if status != 200 || len(groups["items"].([]any)) != 1 {
		t.Fatalf("groups list %d %v", status, groups)
	}
	status, right := request("POST", "/api/v1/admin/proxy/entitlements/"+entitlement+"/rights",
		map[string]any{"group_id": groupID}, "right-1")
	if status != 200 || right["status"] != "granted" {
		t.Fatalf("grant right %d %v", status, right)
	}
	status, release := request("POST", "/api/v1/admin/proxy/machines/"+machine+"/releases",
		map[string]any{"expires_in_seconds": 120}, "release-1")
	if status != 200 || release["state"] != "pending" || release["revision"] != "1" {
		t.Fatalf("publish release %d %v", status, release)
	}
	status, latest := request("GET", "/api/v1/admin/proxy/machines/"+machine+"/releases", nil, "")
	if status != 200 || latest["revision"] != "1" || latest["state"] != "pending" {
		t.Fatalf("latest release %d %v", status, latest)
	}
	if strings.Contains(string(mustJSON(t, release)), "sealed") {
		t.Fatal("sealed artifact leaked in API response")
	}
}

func mustHex(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
