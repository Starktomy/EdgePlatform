package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/protobuf/proto"
)

func testOpaqueID(t *testing.T) []byte {
	t.Helper()
	out := make([]byte, 16)
	if _, err := rand.Read(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func testOpaqueHex(t *testing.T) string {
	t.Helper()
	return hex.EncodeToString(testOpaqueID(t))
}

func testDigest() []byte {
	sum := sha256.Sum256([]byte("provision-test"))
	return sum[:]
}

func isolatedProvisionDB(t *testing.T) *sql.DB {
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
	name := "edge_prov_" + testOpaqueHex(t)[:16]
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
	applyCtx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := migrations.Apply(applyCtx, db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

type provisionFixture struct {
	t           *testing.T
	ctx         context.Context
	db          *sql.DB
	svc         *Service
	secret      []byte
	staff       string
	project     string
	entitlement string
	principal   string
	machine     string
	machineKey  ed25519.PrivateKey
	certDigest  []byte
}

func (f *provisionFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, q, args...); err != nil {
		f.t.Fatalf("exec %s: %v", q, err)
	}
}

func (f *provisionFixture) count(want int, q string, args ...any) {
	f.t.Helper()
	var got int
	if err := f.db.QueryRowContext(f.ctx, q, args...).Scan(&got); err != nil {
		f.t.Fatalf("count %s: %v", q, err)
	}
	if got != want {
		f.t.Fatalf("count got %d want %d: %s", got, want, q)
	}
}

func newProvisionFixture(t *testing.T) *provisionFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	db := isolatedProvisionDB(t)
	secret := bytes.Repeat([]byte{0x4a}, 32)
	svc, err := New(db, secret)
	if err != nil {
		t.Fatal(err)
	}
	f := &provisionFixture{t: t, ctx: ctx, db: db, svc: svc, secret: secret}
	f.staff = testOpaqueHex(t)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)`, f.staff, f.staff+"@example.test")
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','proxy',UNHEX('00000000000000000000000000000000'))`, testOpaqueHex(t), f.staff)

	actor, org, project := testOpaqueHex(t), testOpaqueHex(t), testOpaqueHex(t)
	product, version, order, item, contract := testOpaqueHex(t), testOpaqueHex(t), testOpaqueHex(t), testOpaqueHex(t), testOpaqueHex(t)
	f.project = project
	f.entitlement = testOpaqueHex(t)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, actor, actor+"@example.test")
	f.exec(`INSERT INTO organizations(id,name) VALUES(UNHEX(?),'customer')`, org)
	f.exec(`INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')`, project, org)
	f.exec(`INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')`, org, actor)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, org, project, actor)
	f.exec(`INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),'proxy','published',0,UTC_TIMESTAMP(6))`, product)
	f.exec(`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, version, product)
	f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'subscription','{}')`, version)
	f.exec(`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'paid',100,'CNY','{}')`, order, org, project, testOpaqueHex(t), testDigest())
	f.exec(`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, item, order, project, version)
	f.exec(`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 DAY,'active')`, contract, project, item, version)
	f.exec(`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'subscription',1,'active')`, f.entitlement, project, contract, version)

	f.principal = testOpaqueHex(t)
	allowed, err := json.Marshal(policy.ProxyProtocolsV1())
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO proxy_realms(id,name,allowed_protocols,revision)
 VALUES(UNHEX(?),'edge-subscription-singbox',?,1)`, SubscriptionRealmID, allowed)
	f.exec(`INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy,label,format_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'subscription',UNHEX(?),NULL,'{}','test','sing-box')`,
		f.principal, project, f.entitlement, SubscriptionRealmID)
	f.exec(`INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until)
 VALUES(UNHEX(?),1,UNHEX(?),'singbox-derived-v1',UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, f.principal, f.principal)

	f.machine = testOpaqueHex(t)
	machineOrg := testOpaqueHex(t)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'proxy-node','local','enrolled',0,1,'["singbox_v1"]')`, f.machine, machineOrg)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.machineKey = private
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	f.certDigest = digest[:]
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,?,?,?,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`,
		f.certDigest, f.machine, testDigest(), der, testOpaqueID(t), testDigest())
	return f
}

func TestVLESSProvisioningPublishesEncryptedPlanAndReadyTarget(t *testing.T) {
	f := newProvisionFixture(t)
	templateID := testOpaqueHex(t)
	service, err := f.svc.CreateService(f.ctx, f.staff, "svc-key", CreateServiceInput{
		Name: "primary-vless", Protocol: "vless", MinReady: 1, TemplateID: templateID,
		LinkTransport: "tcp", SecurityMode: "none", ClientOptions: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if service.ID == "" || service.Protocol != "vless" || string(service.ClientOptions) != "{}" {
		t.Fatalf("service = %+v", service)
	}
	replayed, err := f.svc.CreateService(f.ctx, f.staff, "svc-key", CreateServiceInput{
		Name: "primary-vless", Protocol: "vless", MinReady: 1, TemplateID: templateID,
		LinkTransport: "tcp", SecurityMode: "none", ClientOptions: json.RawMessage(`{}`),
	})
	if err != nil {
		// A different template is a different request and must conflict on the key.
		t.Fatal(err)
	}
	if replayed.ID != service.ID {
		t.Fatalf("idempotent service changed: %s != %s", replayed.ID, service.ID)
	}
	service2, err := f.svc.CreateService(f.ctx, f.staff, "svc-second", CreateServiceInput{
		Name: "secondary-vless", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := f.svc.CreateEndpoint(f.ctx, f.staff, "ep-key", CreateEndpointInput{
		ServiceID: service.ID, Host: "127.0.0.1", Port: 443, MachineID: f.machine,
		ListenAddress: "127.0.0.1", ListenPort: 18443, Weight: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.Transport != "tcp" || endpoint.Weight != 3 || endpoint.ListenAddress != "127.0.0.1" {
		t.Fatalf("endpoint = %+v", endpoint)
	}
	endpoint2, err := f.svc.CreateEndpoint(f.ctx, f.staff, "ep-2", CreateEndpointInput{
		ServiceID: service2.ID, Host: "127.0.0.1", Port: 8443, MachineID: f.machine,
		ListenPort: 18444,
	})
	if err != nil {
		t.Fatal(err)
	}
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "group-key", CreateGroupInput{
		Name: "global", Region: "local", EndpointIDs: []string{endpoint.ID, endpoint2.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(group.EndpointIDs) != 2 {
		t.Fatalf("group = %+v", group)
	}
	_, err = f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "right-key", GrantRightInput{GroupID: group.ID})
	if err != nil {
		t.Fatal(err)
	}
	status, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "release-key", ReleaseInput{ExpiresInSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "pending" || status.Revision != "1" || !status.Pending {
		t.Fatalf("release status = %+v", status)
	}
	replay, err := f.svc.PublishRelease(f.ctx, f.staff, f.machine, "release-key", ReleaseInput{ExpiresInSeconds: 120})
	if err != nil || replay.Revision != status.Revision {
		t.Fatalf("release replay = %+v, %v", replay, err)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=UNHEX(?)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=UNHEX(?) AND module=4 AND desired_rev=1 AND active_rev=0", f.machine)
	f.count(2, "SELECT COUNT(*) FROM proxy_endpoint_targets WHERE assignment_id=UNHEX(?)", f.machine)

	// Adding a new entitlement/group after publication invalidates the active
	// machine so the next control poll compiles immediately.
	extraGroup, err := f.svc.CreateGroup(f.ctx, f.staff, "group-extra", CreateGroupInput{
		Name: "extra", Region: "local", EndpointIDs: []string{endpoint2.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "right-extra", GrantRightInput{GroupID: extraGroup.ID}); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=UNHEX(?) AND revision=2 AND active_revision=0", f.machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE id=UNHEX(?) AND desired_rev=2 AND active_rev=0 AND state='preparing'", f.machine)

	var sealed, instruction []byte
	if err := f.db.QueryRowContext(f.ctx, "SELECT sealed_artifact,instruction FROM singbox_releases WHERE machine_id=UNHEX(?) AND revision=1", f.machine).
		Scan(&sealed, &instruction); err != nil {
		t.Fatal(err)
	}
	var step pb.Instruction
	if err := proto.Unmarshal(instruction, &step); err != nil {
		t.Fatal(err)
	}
	if step.Desired == nil || step.Desired.Revision != 1 || len(step.ArtifactSha256) != 32 || step.CoordinatorEpoch != 0 {
		t.Fatalf("instruction = %+v", &step)
	}
	plain, err := device.OpenProxy(sealed, f.machineKey, mustDecode(f.machine))
	if err != nil {
		t.Fatal(err)
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(plain, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.SchemaVersion != 1 {
		t.Fatalf("legacy service should keep schema 1, got %d", manifest.SchemaVersion)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=UNHEX(?) AND requires_v114=FALSE", f.machine)
	plan := manifest.GetProxy()
	if plan == nil || len(plan.Inbounds) != 2 || plan.Access == nil || len(plan.Access.Upsert) != 1 {
		t.Fatalf("manifest plan = %+v", plan)
	}
	if !bytes.Equal(plan.Access.AssignmentId, mustDecode(f.machine)) || plan.Access.Revision != 1 || !plan.Access.FullSnapshot {
		t.Fatal("access snapshot metadata mismatch")
	}
	binding := plan.Access.Upsert[0]
	if hex.EncodeToString(binding.PrincipalId) != f.principal || binding.GetProtocol().GetProtocol() != "vless" ||
		len(binding.GetProtocol().GetSealedMaterial()) != 36 || len(binding.EndpointIds) != 2 {
		t.Fatalf("binding = %+v", binding)
	}
	for _, in := range plan.Inbounds {
		if in.Protocol != "vless" || in.Listener == nil || in.Listener.GetTransport() != artifact.Listener_TCP ||
			!bytes.Equal(in.Listener.Address, []byte{127, 0, 0, 1}) {
			t.Fatalf("inbound = %+v", in)
		}
	}
	f.count(2, "SELECT COUNT(*) FROM proxy_release_bindings WHERE assignment_id=UNHEX(?) AND generation=1", f.machine)
	f.exec(`INSERT INTO access_revocations(id,credential_id,through_generation,force_close,deadline,created_at)
 VALUES(RANDOM_BYTES(16),UNHEX(?),1,TRUE,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, f.principal)
	check := func(want int) {
		t.Helper()
		tx, err := f.db.BeginTx(f.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		now := time.Now().UTC()
		next, err := BuildPlanTx(f.ctx, tx, mustDecode(f.machine), 2, now, now.Add(time.Minute), f.secret)
		if err != nil || len(next.Access.Revoke) != want || len(next.Access.Upsert) != 0 {
			t.Fatalf("reissued revoked credential or wrong scoped set: %+v %v", next, err)
		}
		other, err := loadRevocationsTx(f.ctx, tx, testOpaqueID(t), now)
		if err != nil || len(other) != 0 {
			t.Fatalf("unrelated machine got revocations: %v %v", other, err)
		}
	}
	check(1)
	f.exec("UPDATE proxy_release_bindings SET valid_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	check(0)
	f.exec("UPDATE singbox_releases SET bindings_indexed=FALSE")
	check(1)
	f.exec("UPDATE singbox_releases SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	check(0)
	f.count(1, "SELECT COUNT(*) FROM access_revocations")

}

func TestProvisioningRequiresProxyRoleAndValidGrant(t *testing.T) {
	f := newProvisionFixture(t)
	noRole := testOpaqueHex(t)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)`, noRole, noRole+"@example.test")
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','cdn',UNHEX('00000000000000000000000000000000'))`, testOpaqueHex(t), noRole)
	if _, err := f.svc.CreateService(f.ctx, noRole, "denied", CreateServiceInput{
		Name: "denied", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "none",
	}); err != ErrDenied {
		t.Fatalf("role denial = %v", err)
	}
	service, err := f.svc.CreateService(f.ctx, f.staff, "svc", CreateServiceInput{
		Name: "svc", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := f.svc.CreateEndpoint(f.ctx, f.staff, "ep", CreateEndpointInput{
		ServiceID: service.ID, Host: "127.0.0.1", Port: 443, MachineID: f.machine, ListenPort: 18443,
	})
	if err != nil {
		t.Fatal(err)
	}
	group, err := f.svc.CreateGroup(f.ctx, f.staff, "group", CreateGroupInput{
		Name: "group", Region: "local", EndpointIDs: []string{endpoint.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if _, err := f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "past", GrantRightInput{GroupID: group.ID, ValidUntil: &past}); err != ErrInvalid {
		t.Fatalf("past grant = %v", err)
	}
	if _, err := f.svc.GrantRight(f.ctx, f.staff, f.entitlement, "bad-group", GrantRightInput{GroupID: testOpaqueHex(t)}); err != ErrNotFound {
		t.Fatalf("missing group = %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM proxy_group_rights WHERE entitlement_id=UNHEX(?)", f.entitlement)
}

func TestServiceAndEndpointValidation(t *testing.T) {
	f := newProvisionFixture(t)
	base := CreateServiceInput{Name: "invalid", Protocol: "vless", MinReady: 1,
		TemplateID: testOpaqueHex(t), LinkTransport: "tcp", SecurityMode: "none"}
	cases := []struct {
		name   string
		mutate func(*CreateServiceInput)
	}{
		{"http protocol", func(in *CreateServiceInput) { in.Protocol = "http" }},
		{"reality websocket", func(in *CreateServiceInput) {
			in.SecurityMode, in.LinkTransport, in.ClientOptions = "reality", "ws", json.RawMessage(`{"server_name":"a.example","ws_path":"/ws"}`)
		}},
		{"reality private handshake", func(in *CreateServiceInput) {
			in.SecurityMode, in.ClientOptions = "reality", json.RawMessage(`{"server_name":"10.0.0.1"}`)
		}},
		{"reality internal name", func(in *CreateServiceInput) {
			in.SecurityMode, in.ClientOptions = "reality", json.RawMessage(`{"server_name":"service.internal"}`)
		}},
		{"reality missing server name", func(in *CreateServiceInput) {
			in.SecurityMode, in.ClientOptions = "reality", json.RawMessage(`{}`)
		}},
		{"hysteria missing bitrate", func(in *CreateServiceInput) {
			in.Protocol, in.LinkTransport, in.SecurityMode = "hysteria", "quic", "tls"
			in.ClientOptions = json.RawMessage(`{"server_name":"h.example","up_mbps":10}`)
		}},
		{"unsupported shadowsocks cipher", func(in *CreateServiceInput) {
			in.Protocol, in.SecurityMode = "shadowsocks", "native"
			in.ClientOptions = json.RawMessage(`{"method":"2022-blake3-chacha20-poly1305"}`)
		}},
		{"websocket without path", func(in *CreateServiceInput) {
			in.LinkTransport = "ws"
		}},
		{"vmess legacy alter id", func(in *CreateServiceInput) {
			in.Protocol, in.ClientOptions = "vmess", json.RawMessage(`{"alter_id":1}`)
		}},
	}
	for i, tc := range cases {
		input := base
		input.Name = "invalid-" + string(rune('a'+i))
		tc.mutate(&input)
		if _, err := f.svc.CreateService(f.ctx, f.staff, "invalid-"+string(rune('a'+i)), input); err != ErrInvalid {
			t.Fatalf("%s error = %v, want invalid", tc.name, err)
		}
	}
	tlsService, err := f.svc.CreateService(f.ctx, f.staff, "tls-service", CreateServiceInput{
		Name: "tls", Protocol: "trojan", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "tls",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateEndpoint(f.ctx, f.staff, "missing-cert", CreateEndpointInput{
		ServiceID: tlsService.ID, Host: "tls.example.test", Port: 443, MachineID: f.machine, ListenPort: 18443,
	}); err != ErrInvalid {
		t.Fatalf("missing TLS cert error = %v", err)
	}
	fingerprint := sha256.Sum256([]byte("tls-cert"))
	if _, err := f.svc.CreateEndpoint(f.ctx, f.staff, "first-cert", CreateEndpointInput{
		ServiceID: tlsService.ID, Host: "tls.example.test", Port: 443, MachineID: f.machine,
		ListenPort: 18443, TLSCertificateSHA256: hex.EncodeToString(fingerprint[:]),
	}); err != nil {
		t.Fatal(err)
	}
	otherService, err := f.svc.CreateService(f.ctx, f.staff, "other-service", CreateServiceInput{
		Name: "other", Protocol: "vless", MinReady: 1, TemplateID: testOpaqueHex(t),
		LinkTransport: "tcp", SecurityMode: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateEndpoint(f.ctx, f.staff, "duplicate-port", CreateEndpointInput{
		ServiceID: otherService.ID, Host: "127.0.0.1", Port: 443, MachineID: f.machine, ListenPort: 18443,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate endpoint port error = %v", err)
	}
	if _, err := f.svc.CreateEndpoint(f.ctx, f.staff, "public-plaintext", CreateEndpointInput{
		ServiceID: otherService.ID, Host: "public.example.test", Port: 443, MachineID: f.machine, ListenPort: 18444,
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("public plaintext endpoint error = %v", err)
	}
}

func TestUnrelatedHistoricalRevocationsDoNotBlockPlans(t *testing.T) {
	f := newProvisionFixture(t)
	f.exec("INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,policy) SELECT UNHEX(LPAD(HEX(seq),32,'0')),UNHEX(?),UNHEX(?),'subscription',UNHEX(?),'{}' FROM seq_1_to_4097", f.project, f.entitlement, SubscriptionRealmID)
	f.exec("INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until,revoked_at) SELECT UNHEX(LPAD(HEX(seq),32,'0')),1,UNHEX(LPAD(HEX(seq),32,'0')),'singbox-derived-v1',UTC_TIMESTAMP()-INTERVAL 1 DAY,UTC_TIMESTAMP()-INTERVAL 2 DAY FROM seq_1_to_4097")
	f.exec("INSERT INTO access_revocations(id,credential_id,through_generation,force_close,deadline,created_at) SELECT RANDOM_BYTES(16),credential_id,1,1,UTC_TIMESTAMP()-INTERVAL 2 DAY,UTC_TIMESTAMP()-INTERVAL 2 DAY FROM credential_versions WHERE revoked_at IS NOT NULL LIMIT 4097")
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	history, err := loadRevocationsTx(f.ctx, tx, mustDecode(f.machine), time.Now())
	if err != nil || len(history) != 0 {
		t.Fatalf("unrelated history loaded: %d %v", len(history), err)
	}
}
