package subscription

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/migrations"
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
	"github.com/go-sql-driver/mysql"
)

func testID(t *testing.T) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func testDigest() []byte {
	sum := sha256.Sum256([]byte("subscription-test"))
	return sum[:]
}

func isolatedSubscriptionDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_SUBSCRIPTION_TEST_SOCKET")
	if socket == "" {
		socket = os.Getenv("EDGE_CDN_TEST_SOCKET")
	}
	if socket == "" {
		t.Skip("set EDGE_SUBSCRIPTION_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User = "unix", socket, "root"
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "edge_sub_" + strings.ReplaceAll(testID(t), "-", "")[:18]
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

type subscriptionFixture struct {
	t            *testing.T
	db           *sql.DB
	svc          *Service
	ctx          context.Context
	actor        string
	org          string
	project      string
	ent          string
	group        string
	other        string
	otherOrg     string
	otherProject string
	otherEnt     string
	otherGroup   string
	machine      string
	assign       string
	credDigest   []byte
}

func (f *subscriptionFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("exec %s: %v", q, err)
	}
}

func (f *subscriptionFixture) count(want int, q string, args ...any) {
	f.t.Helper()
	var got int
	if err := f.db.QueryRowContext(f.ctx, q, args...).Scan(&got); err != nil || got != want {
		f.t.Fatalf("count want %d got %d (%v) for %s", want, got, err, q)
	}
}

func (f *subscriptionFixture) tenant(label string) (actor, org, project, ent, group string) {
	f.t.Helper()
	actor, org, project = testID(f.t), testID(f.t), testID(f.t)
	product, version, order, item, contract := testID(f.t), testID(f.t), testID(f.t), testID(f.t), testID(f.t)
	ent, group = testID(f.t), testID(f.t)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, actor, actor+"@example.test")
	f.exec(`INSERT INTO organizations(id,name) VALUES(UNHEX(?),?)`, org, label+" org")
	f.exec(`INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')`, project, org)
	f.exec(`INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')`, org, actor)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, org, project, actor)
	f.exec(`INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),?,'published',0,UTC_TIMESTAMP(6))`, product, label)
	f.exec(`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, version, product)
	f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'subscription','{}')`, version)
	f.exec(`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'paid',100,'CNY','{}')`, order, org, project, testID(f.t), testDigest())
	f.exec(`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, item, order, project, version)
	f.exec(`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 DAY,'active')`, contract, project, item, version)
	f.exec(`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'subscription',1,'active')`, ent, project, contract, version)
	f.exec(`INSERT INTO proxy_groups(id,name,revision,region) VALUES(UNHEX(?),?,1,?)`, group, "group-"+testID(f.t), label)
	f.exec(`INSERT INTO proxy_group_rights(id,entitlement_id,group_id,valid_until)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, testID(f.t), ent, group)
	return
}

func newSubscriptionFixture(t *testing.T) *subscriptionFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	db := isolatedSubscriptionDB(t)
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	svc, err := New(db, secret)
	if err != nil {
		t.Fatal(err)
	}
	f := &subscriptionFixture{t: t, db: db, svc: svc, ctx: ctx}
	f.actor, f.org, f.project, f.ent, f.group = f.tenant("primary")
	f.other, f.otherOrg, f.otherProject, f.otherEnt, f.otherGroup = f.tenant("other")
	f.ensureRealm()
	f.machine = testID(t)
	f.assign = testID(t)
	f.credDigest = make([]byte, 32)
	for i := range f.credDigest {
		f.credDigest[i] = byte(i + 50)
	}
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'edge','local','online',1,1,'["vless","shadowsocks"]')`, f.machine, f.org)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,? ,UNHEX(?),?,1,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, f.credDigest, f.machine, f.credDigest,
		[]byte("test-leaf"), testID(t), testDigest())
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),4,UNHEX(?),1,1,'active')`, f.assign, f.org, f.machine, testID(t))
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 VALUES(UNHEX(?),UNHEX(?),1,UNHEX(?),?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, f.machine, testID(t), testID(t), f.credDigest)
	return f
}

func (f *subscriptionFixture) ensureRealm() {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	if err := EnsureRealmTx(f.ctx, tx); err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *subscriptionFixture) addEndpoint(ent, group, protocol, linkTransport, security, flow, options string, published, ready bool) (endpoint, service string) {
	return f.addEndpointWith(ent, group, protocol, linkTransport, security, flow, options, protocol+".example.test", 443, "tcp", published, ready)
}

func (f *subscriptionFixture) addEndpointWith(ent, group, protocol, linkTransport, security, flow, options, host string, port int, endpointTransport string, published, ready bool) (endpoint, service string) {
	f.t.Helper()
	endpoint, service = testID(f.t), testID(f.t)
	var publishedValue any
	if published {
		publishedValue = 1
	}
	f.exec(`INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key,client_options)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,1,?,?,?,?)`, service, f.org, "svc-"+service[:12], protocol, []byte("ignored"), linkTransport, security, flow, options)
	f.exec(`INSERT INTO proxy_endpoints(id,service_id,host,port,transport,catalog_revision,published_revision)
 VALUES(UNHEX(?),UNHEX(?),?,?,? ,1,?)`, endpoint, service, host, port, endpointTransport, publishedValue)
	f.exec(`INSERT INTO endpoint_realms(id,endpoint_id,realm_id) VALUES(UNHEX(?),UNHEX(?),UNHEX(?))`, testID(f.t), endpoint, SubscriptionRealmID)
	f.exec(`INSERT INTO proxy_group_members(id,group_id,endpoint_id) VALUES(UNHEX(?),UNHEX(?),UNHEX(?))`, testID(f.t), group, endpoint)
	until := "UTC_TIMESTAMP(6)+INTERVAL 1 DAY"
	if !ready {
		until = "UTC_TIMESTAMP(6)-INTERVAL 1 MINUTE"
	}
	f.exec(`INSERT INTO proxy_endpoint_targets(endpoint_id,assignment_id,weight,ready_until)
 VALUES(UNHEX(?),UNHEX(?),1,`+until+`)`, endpoint, f.assign)
	if published && ready && ent == f.ent {
		f.stageBinding(f.assign, endpoint)
	}
	return endpoint, service
}

func (f *subscriptionFixture) stageBinding(assignment, endpoint string) {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	grant, err := metering.AllocateGrantTx(f.ctx, tx, encodeID(assignment), encodeID(f.ent), now, now.Add(time.Hour))
	if err != nil || grant == nil {
		f.t.Fatalf("allocate grant %v %v", grant, err)
	}
	if err := tx.Commit(); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO proxy_release_bindings (assignment_id,revision,principal_id,credential_id,generation,endpoint_id,grant_id,valid_until)
 SELECT UNHEX(?),1,p.id,p.id,v.generation,UNHEX(?),?,v.valid_until FROM proxy_principals p
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id AND v.revoked_at IS NULL
 WHERE p.entitlement_id=UNHEX(?)`, assignment, endpoint, grant.Id, f.ent)
}

func (f *subscriptionFixture) create(key string) Issued {
	f.t.Helper()
	issued, err := f.svc.CreateSubscription(WithRequestID(f.ctx, testID(f.t)), f.actor, f.project, key, CreateInput{
		EntitlementID: f.ent, Name: "primary", Format: "sing-box",
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return issued
}

func TestCreateListRotateRevokeAndTokenHiding(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("create-1")
	if issued.ID == "" || issued.Value == "" || len(issued.Value) != 43 || issued.ExpiresAt == "" {
		t.Fatalf("issued = %+v", issued)
	}
	f.count(1, "SELECT COUNT(*) FROM proxy_principals WHERE id=UNHEX(?) AND kind='subscription' AND label='primary' AND format_key='sing-box'", issued.ID)
	f.count(1, "SELECT COUNT(*) FROM subscription_tokens WHERE principal_id=UNHEX(?)", issued.ID)
	var stored []byte
	if err := f.db.QueryRowContext(f.ctx, "SELECT digest FROM subscription_tokens WHERE principal_id=UNHEX(?)", issued.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	raw, _ := decodeToken(issued.Value)
	expected := sha256.Sum256(raw)
	if string(stored) != string(expected[:]) || strings.Contains(string(stored), issued.Value) {
		t.Fatal("token was stored in plaintext or with wrong digest")
	}
	replay, err := f.svc.CreateSubscription(WithRequestID(f.ctx, testID(t)), f.actor, f.project, "create-1", CreateInput{
		EntitlementID: f.ent, Name: "primary", Format: "sing-box",
	})
	if !errors.Is(err, ErrConflict) || replay.Value != "" {
		t.Fatalf("idempotent replay revealed token: %+v %v", replay, err)
	}
	if _, err := f.svc.CreateSubscription(f.ctx, f.actor, f.project, "create-2", CreateInput{
		EntitlementID: f.ent, Name: "second", Format: "sing-box",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("second active subscription: %v", err)
	}
	if _, err := f.svc.CreateSubscription(f.ctx, f.actor, f.project, "bad-format", CreateInput{
		EntitlementID: f.ent, Name: "bad", Format: "xray",
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad format: %v", err)
	}
	if _, err := f.svc.CreateSubscription(f.ctx, f.actor, f.otherProject, "foreign", CreateInput{
		EntitlementID: f.otherEnt, Name: "foreign", Format: "sing-box",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign project: %v", err)
	}
	page, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 25)
	if err != nil || len(page) != 1 || page[0].ID != issued.ID || page[0].State != "active" ||
		page[0].CredentialGeneration != "1" || page[0].ReadyEndpoints != 0 || page[0].Name != "primary" {
		t.Fatalf("page = %+v %v", page, err)
	}
	rotated, err := f.svc.RotateSubscription(WithRequestID(f.ctx, testID(t)), f.actor, f.project, "rotate-token", issued.ID, false)
	if err != nil || rotated.Value == "" || rotated.Value == issued.Value {
		t.Fatalf("token rotation = %+v %v", rotated, err)
	}
	f.count(0, "SELECT COUNT(*) FROM subscription_tokens WHERE digest=? AND revoked_at IS NULL", expected[:])
	if _, err := f.svc.RotateSubscription(f.ctx, f.actor, f.project, "rotate-token", issued.ID, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("rotation replay: %v", err)
	}
	rotated2, err := f.svc.RotateSubscription(f.ctx, f.actor, f.project, "rotate-identity", issued.ID, true)
	if err != nil || rotated2.Value == "" {
		t.Fatalf("identity rotation = %+v %v", rotated2, err)
	}
	f.count(2, "SELECT COUNT(*) FROM credential_versions WHERE principal_id=UNHEX(?)", issued.ID)
	f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE principal_id=UNHEX(?) AND generation=1 AND revoked_at IS NOT NULL", issued.ID)
	f.count(1, "SELECT COUNT(*) FROM access_revocations WHERE credential_id=UNHEX(?) AND through_generation=1", issued.ID)
	if err := f.svc.RevokeSubscription(f.ctx, f.actor, f.project, "revoke-1", issued.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RevokeSubscription(f.ctx, f.actor, f.project, "revoke-1", issued.ID); err != nil {
		t.Fatal(err)
	}
	f.count(2, "SELECT COUNT(*) FROM credential_versions WHERE principal_id=UNHEX(?) AND revoked_at IS NOT NULL", issued.ID)
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='subscription.revoke' AND resource_id=UNHEX(?)", issued.ID)
	page, err = f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 25)
	if err != nil || len(page) != 1 || page[0].State != "revoked" {
		t.Fatalf("revoked page = %+v %v", page, err)
	}
}

func TestRenderSelectsReadyAuthorizedEndpoints(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("render-1")
	vless, _ := f.addEndpoint(f.ent, f.group, "vless", "ws", "tls", "", `{"server_name":"sni.example","ws_path":"/ws"}`, true, true)
	ss, _ := f.addEndpoint(f.ent, f.group, "shadowsocks", "tcp", "native", "", `{"method":"2022-blake3-aes-256-gcm"}`, true, true)
	f.addEndpoint(f.ent, f.group, "vless", "tcp", "none", "", `{}`, false, true)
	f.addEndpoint(f.ent, f.group, "vless", "tcp", "none", "", `{}`, true, false)
	f.addEndpoint(f.otherEnt, f.otherGroup, "vless", "tcp", "none", "", `{}`, true, true)
	cfg, err := f.svc.RenderToken(f.ctx, issued.Value)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := jsonUnmarshal(cfg, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Outbounds) != 2 || parsed.Route["final"] != parsed.Outbounds[0]["tag"] {
		t.Fatalf("client config = %s", cfg)
	}
	byType := make(map[string]map[string]any)
	for _, outbound := range parsed.Outbounds {
		byType[outbound["type"].(string)] = outbound
	}
	v := byType["vless"]
	if v["server"] != "vless.example.test" || v["tls"].(map[string]any)["server_name"] != "sni.example" ||
		v["transport"].(map[string]any)["path"] != "/ws" || !strings.Contains(v["uuid"].(string), "-") {
		t.Fatalf("vless outbound = %+v", v)
	}
	ssPassword, _ := byType["shadowsocks"]["password"].(string)
	ssParts := strings.Split(ssPassword, ":")
	if byType["shadowsocks"]["method"] != "2022-blake3-aes-256-gcm" || len(ssParts) != 2 {
		t.Fatalf("shadowsocks outbound = %+v", byType["shadowsocks"])
	}
	for _, part := range ssParts {
		raw, err := base64.StdEncoding.DecodeString(part)
		if err != nil || len(raw) != 32 {
			t.Fatalf("shadowsocks 2022 key part = %q: %v", part, err)
		}
	}
	// Determinism: exact same client config for the same token and identity.
	cfg2, err := f.svc.RenderToken(f.ctx, issued.Value)
	if err != nil || string(cfg) != string(cfg2) {
		t.Fatalf("non-deterministic client config: %v", err)
	}
	// An options document with an unknown key is skipped, not reflected.
	f.addEndpoint(f.ent, f.group, "vless", "tcp", "none", "", `{"evil":"/etc/passwd"}`, true, true)
	cfg3, err := f.svc.RenderToken(f.ctx, issued.Value)
	if err != nil || strings.Contains(string(cfg3), "/etc/passwd") || strings.Contains(string(cfg3), "evil") {
		t.Fatalf("unsafe client option leaked: %s %v", cfg3, err)
	}
	_ = vless
	_ = ss
}

func TestConcurrentCreateAndSecretDerivation(t *testing.T) {
	f := newSubscriptionFixture(t)
	const count = 4
	keys := make([]string, count)
	for i := range keys {
		keys[i] = "concurrent-" + string(rune('a'+i))
	}
	var wg sync.WaitGroup
	var issued [count]Issued
	var errs [count]error
	for i := range count {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			issued[i], errs[i] = f.svc.CreateSubscription(f.ctx, f.actor, f.project, keys[i], CreateInput{
				EntitlementID: f.ent, Name: "concurrent", Format: "sing-box",
			})
		}(i)
	}
	wg.Wait()
	success := 0
	var winner Issued
	for i := range count {
		if errs[i] == nil {
			success++
			winner = issued[i]
			if issued[i].Value == "" {
				t.Fatal("successful create returned no token")
			}
		} else if !errors.Is(errs[i], ErrConflict) {
			t.Fatalf("unexpected concurrent error: %v", errs[i])
		}
	}
	if success != 1 {
		t.Fatalf("successful concurrent creates = %d, want 1", success)
	}
	f.count(1, "SELECT COUNT(*) FROM subscription_tokens WHERE principal_id=(SELECT id FROM proxy_principals WHERE entitlement_id=UNHEX(?))", f.ent)
	first, _ := proxyidentity.UUID(f.svc.secret, "vless", winner.ID, winner.ID, 1)
	second, _ := proxyidentity.UUID(f.svc.secret, "vless", winner.ID, winner.ID, 2)
	other, _ := proxyidentity.UUID(append([]byte(nil), f.svc.secret...), "vless", winner.ID, winner.ID, 1)
	if first != other || first == second || len(mustHex(first)) != 16 {
		t.Fatal("identity derivation is not stable or generation-isolated")
	}
}

func mustHex(value string) []byte {
	out, _ := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return out
}

// small JSON wrapper keeps imports easy to audit in the test file.
func jsonUnmarshal(data []byte, dst any) error {
	return json.Unmarshal(data, dst)
}

func TestRenderAllSupportedSingBoxProtocols(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("all-protocols")
	f.exec(`UPDATE machines SET capabilities=JSON_ARRAY('singbox_v1',?) WHERE id=UNHEX(?)`, policy.SingBox114Capability, f.machine)
	f.count(1, `SELECT COUNT(*) FROM proxy_realms WHERE id=UNHEX(?) AND JSON_CONTAINS(allowed_protocols,'"shadowtls"')`, SubscriptionRealmID)
	type endpointSpec struct {
		protocol, link, security, options, transport string
	}
	specs := []endpointSpec{
		{"vless", "tcp", "tls", `{"server_name":"vless.example"}`, "tcp"},
		{"vmess", "ws", "tls", `{"server_name":"vmess.example","ws_path":"/vm","security":"aes-128-gcm","alter_id":1}`, "tcp"},
		{"trojan", "grpc", "tls", `{"server_name":"trojan.example","grpc_service":"svc"}`, "tcp"},
		{"shadowsocks", "tcp", "native", `{"method":"2022-blake3-aes-128-gcm"}`, "tcp"},
		{"shadowtls", "tcp", "native", `{"method":"aes-128-gcm","shadowtls_handshake_server":"cdn.example.org"}`, "tcp"},
		{"hysteria", "quic", "tls", `{"server_name":"hy.example","up_mbps":10,"down_mbps":20}`, "udp"},
		{"hysteria2", "quic", "tls", `{"server_name":"hy2.example"}`, "udp"},
		{"tuic", "quic", "tls", `{"server_name":"tuic.example","congestion_control":"bbr"}`, "udp"},
		{"naive", "tcp", "tls", `{"server_name":"naive.example"}`, "tcp"},
		{"anytls", "tcp", "tls", `{"server_name":"anytls.example"}`, "tcp"},
		{"mieru", "tcp", "native", `{}`, "tcp"},
	}
	for _, spec := range specs {
		f.addEndpointWith(f.ent, f.group, spec.protocol, spec.link, spec.security, "", spec.options,
			spec.protocol+".example.test", 443, spec.transport, true, true)
	}
	cfg, err := f.svc.RenderToken(f.ctx, issued.Value)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(cfg, &parsed); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool)
	for _, outbound := range parsed.Outbounds {
		got[outbound["type"].(string)] = true
	}
	for _, spec := range specs {
		if !got[spec.protocol] {
			t.Errorf("missing %s outbound: %v", spec.protocol, got)
		}
	}
}

func TestRenderRejectsIncompleteAndUnsafeEndpoints(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("reject-invalid")
	f.addEndpointWith(f.ent, f.group, "vless", "grpc", "tls", "", `{}`, "vless.example.test", 443, "tcp", true, true)
	f.addEndpointWith(f.ent, f.group, "hysteria", "quic", "tls", "", `{}`, "hy.example.test", 443, "udp", true, true)
	f.addEndpointWith(f.ent, f.group, "vless", "tcp", "reality", "", `{}`, "reality.example.test", 443, "tcp", true, true)
	f.addEndpointWith(f.ent, f.group, "vless", "tcp", "none", "", `{"evil":"/etc/passwd"}`, "evil.example.test", 443, "tcp", true, true)
	f.addEndpointWith(f.ent, f.group, "vless", "tcp", "none", "", `{}`, "http://127.0.0.1/private", 443, "tcp", true, true)
	if _, err := f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrNoReadyEndpoints) {
		t.Fatalf("incomplete endpoints rendered: %v", err)
	}
}

func TestExpiredTokenAndNoReadyEndpoints(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("expires")
	if _, err := f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrNoReadyEndpoints) {
		t.Fatalf("no endpoints: %v", err)
	}
	f.exec(`UPDATE subscription_tokens SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 MINUTE WHERE principal_id=UNHEX(?)`, issued.ID)
	if _, err := f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token: %v", err)
	}
	if _, err := f.svc.RotateSubscription(f.ctx, f.actor, f.project, "rotate-expired", issued.ID, false); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired rotation: %v", err)
	}
	if _, err := f.svc.RenderToken(f.ctx, "not-a-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("malformed token: %v", err)
	}
}

func TestReadyMinimumCountsDistinctAuthorizedMachines(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("replicas")
	_, service := f.addEndpoint(f.ent, f.group, "vless", "tcp", "tls", "", "{}", true, true)
	second, _ := f.addEndpointWith(f.ent, f.group, "vless", "tcp", "tls", "", "{}", "v2.example.test", 443, "tcp", true, true)
	f.exec("UPDATE proxy_endpoints SET service_id=UNHEX(?) WHERE id=UNHEX(?)", service, second)
	f.exec("UPDATE proxy_services SET min_ready=2 WHERE id=UNHEX(?)", service)
	check := func(want int) {
		t.Helper()
		list, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 10)
		if err != nil || len(list) != 1 || list[0].ReadyEndpoints != want {
			t.Fatalf("expected %d ready endpoints, got %+v (%v)", want, list, err)
		}
		cfg, err := f.svc.RenderToken(f.ctx, issued.Value)
		if want == 0 {
			if !errors.Is(err, ErrNoReadyEndpoints) {
				t.Fatalf("below minimum: %v", err)
			}
			return
		}
		var parsed struct{ Outbounds []map[string]any }
		if err != nil || jsonUnmarshal(cfg, &parsed) != nil || len(parsed.Outbounds) != want {
			t.Fatalf("expected %d rendered endpoints: %v", want, err)
		}
	}
	check(0)
	node, assignment, digest := testID(t), testID(t), testDigest()
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'edge2','remote','online',1,1,'["vless"]')`, node, f.org)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,?,UNHEX(?),?,1,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, digest, node, digest, []byte("test-leaf"), testID(t), digest)
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 VALUES(UNHEX(?),UNHEX(?),1,UNHEX(?),?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, node, testID(t), testID(t), digest)
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),4,UNHEX(?),1,1,'active')`, assignment, f.org, node, testID(t))
	f.exec(`UPDATE proxy_endpoint_targets SET assignment_id=UNHEX(?) WHERE endpoint_id=UNHEX(?)`, assignment, second)
	check(0) // A healthy assignment without the identity is insufficient.
	f.exec("UPDATE quota_periods SET ceiling=ceiling*2")
	f.stageBinding(assignment, second)
	check(2)
	f.exec("UPDATE proxy_group_members SET group_id=UNHEX(?) WHERE endpoint_id=UNHEX(?)", f.otherGroup, second)
	check(0)
	f.exec("UPDATE proxy_group_members SET group_id=UNHEX(?) WHERE endpoint_id=UNHEX(?)", f.group, second)
	check(2)
	f.exec("UPDATE assignments SET state='degraded' WHERE id=UNHEX(?)", assignment)
	check(0)
	f.exec("UPDATE assignments SET state='active' WHERE id=UNHEX(?)", assignment)
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)", node)
	check(0)
	f.addEndpoint(f.ent, f.group, "trojan", "tcp", "tls", "", "{}", true, true)
	check(1)
}

func TestTLSFreeEndpointsRequireLiteralLoopback(t *testing.T) {
	for _, host := range []string{"proxy.example", "localhost", "10.0.0.1", "93.184.216.2", "::ffff:127.0.0.1", "::1%lo", "127.1"} {
		if ValidEndpointHost(host, "none") {
			t.Fatalf("accepted TLS-free destination %q", host)
		}
	}
	for _, protocol := range []string{"vless", "vmess"} {
		for _, host := range []string{"127.0.0.1", "127.0.0.9", "::1"} {
			e := readyEndpoint{Host: host, Port: 443, Protocol: protocol, Transport: "tcp", LinkTransport: "tcp", SecurityMode: "none"}
			s := &Service{secret: make([]byte, 32)}
			if _, err := s.renderConfig(testID(t), 1, []readyEndpoint{e}); err != nil {
				t.Fatalf("local %s endpoint: %v", protocol, err)
			}
			e.Host = "legacy.example"
			if _, err := s.renderConfig(testID(t), 1, []readyEndpoint{e}); !errors.Is(err, ErrNoReadyEndpoints) {
				t.Fatalf("nonlocal %s endpoint: %v", protocol, err)
			}
		}
	}
}

func TestUnsafeImportedEndpointsExcludedFromSubscription(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("legacy")
	for _, protocol := range []string{"vless", "vmess"} {
		f.addEndpoint(f.ent, f.group, protocol, "tcp", "none", "", `{}`, true, true)
	}
	if _, err := f.svc.RenderToken(f.ctx, issued.Value); !errors.Is(err, ErrNoReadyEndpoints) {
		t.Fatalf("issued a remote TLS-free subscription: %v", err)
	}
	f.addEndpointWith(f.ent, f.group, "vless", "tcp", "none", "", `{}`, "127.0.0.1", 445, "tcp", true, true)
	f.addEndpointWith(f.ent, f.group, "vmess", "tcp", "none", "", `{}`, "::1", 446, "tcp", true, true)
	list, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil || len(list) != 1 || list[0].ReadyEndpoints != 2 {
		t.Fatalf("wrong ready endpoint count: %v", err)
	}
	cfg, err := f.svc.RenderToken(f.ctx, issued.Value)
	if err != nil || strings.Contains(string(cfg), ".example.test") {
		t.Fatalf("unexpected rendered endpoints: %v", err)
	}
}

func TestReadinessRequiresCurrentSnapshotAndLiveGrant(t *testing.T) {
	f := newSubscriptionFixture(t)
	issued := f.create("entitled")
	f.addEndpoint(f.ent, f.group, "vless", "tcp", "tls", "", "{}", true, true)
	check := func(want int) {
		t.Helper()
		page, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 10)
		if err != nil || len(page) != 1 || page[0].ReadyEndpoints != want {
			t.Fatalf("page %+v: %v", page, err)
		}
		_, err = f.svc.RenderToken(f.ctx, issued.Value)
		if want == 0 && !errors.Is(err, ErrNoReadyEndpoints) || want > 0 && err != nil {
			t.Fatalf("render: %v", err)
		}
	}
	check(1)
	f.exec("UPDATE quota_grants SET consumed=reserved")
	check(0)
	f.exec("UPDATE quota_grants SET consumed=0")
	f.exec("UPDATE assignments SET active_rev=2,desired_rev=2")
	check(0)
	f.exec("UPDATE proxy_release_bindings SET revision=2")
	check(1)
	f.exec("DELETE FROM proxy_release_bindings")
	check(0)
}

func TestSubscriptionStatusPageHasConstantQueryCount(t *testing.T) {
	f := newSubscriptionFixture(t)
	f.db.SetMaxOpenConns(1)
	f.exec(`INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,policy)
 SELECT UNHEX(LPAD(HEX(seq),32,'0')),UNHEX(?),UNHEX(?),'subscription',UNHEX(?),'{}' FROM seq_1_to_101`, f.project, f.ent, SubscriptionRealmID)
	f.exec(`INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until)
 SELECT id,1,id,'singbox-derived-v1',UTC_TIMESTAMP(6)+INTERVAL 1 DAY FROM proxy_principals`)
	f.exec(`INSERT INTO subscription_tokens(digest,principal_id,project_id,entitlement_id,expires_at)
 SELECT RANDOM_BYTES(32),id,project_id,entitlement_id,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR FROM proxy_principals`)
	f.addEndpoint(f.ent, f.group, "vless", "tcp", "tls", "", "{}", true, true)
	count := func() uint64 {
		var key string
		var n uint64
		if err := f.db.QueryRow("SHOW SESSION STATUS LIKE 'Com_stmt_execute'").Scan(&key, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	page, err := f.svc.SubscriptionsPage(f.ctx, f.actor, f.project, "", 100)
	if err != nil || len(page) != 101 {
		t.Fatalf("page %d %v", len(page), err)
	}
	n := count() - before
	t.Logf("100 accounts + lookahead: %d prepared executions", n)
	if n > 6 {
		t.Fatalf("unexpected fan-out %d", n)
	}
	for _, item := range page {
		if item.ReadyEndpoints != 1 || item.State != "active" || item.CredentialGeneration != "1" || item.AccessPolicy.Revision != "0" {
			t.Fatalf("unexpected subscription %+v", item)
		}
	}
}
