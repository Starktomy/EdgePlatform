package machinestream

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/contracts/device"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestProxyReleaseRecovery(t *testing.T) {
	f := newFixture(t)
	key, cert := proxyTestCertificate(t)
	f.exec("UPDATE machine_credentials SET cert_digest=?,leaf_der=? WHERE cert_digest=?", cert[:], key.der, f.cert)
	f.cert = cert[:]
	f.exec("INSERT INTO forward_control(id,machine_id,http_port,socks_port) VALUES(1,?,18080,18081)", f.machine)

	replica := func() (*Service, *session) {
		s := New(f.db, random(16), nil, 2*time.Second, 30*time.Second)
		c, err := s.acquire(f.ctx, f.machine, f.cert)
		must(t, err)
		c.forwardProxy = true
		return s, c
	}
	dispatch := func(s *Service, c *session) *pb.Instruction {
		t.Helper()
		i, err := nextInstruction(s, f, c)
		must(t, err)
		if i == nil {
			t.Fatal("expected a forward release")
		}
		return i
	}
	fetch := func(s *Service, c *session, i *pb.Instruction, want codes.Code) []byte {
		t.Helper()
		data, err := s.ProxyArtifact(f.ctx, c.machine, c.cert,
			&pb.ArtifactRequest{ArtifactId: i.ArtifactId, Session: c.wire, Target: i.Desired.Target})
		if status.Code(err) != want {
			t.Fatalf("Fetch code %s, want %s", status.Code(err), want)
		}
		return data
	}
	ack := func(s *Service, c *session, result *pb.Result, want pb.Disposition) {
		t.Helper()
		out, err := s.proxyReceipt(f.ctx, c, result)
		must(t, err)
		if out.GetReceiptAck().GetDisposition() != want {
			t.Fatalf("receipt disposition %s, want %s", out.GetReceiptAck().GetDisposition(), want)
		}
	}

	s1, c1 := replica()
	first := dispatch(s1, c1)
	sealed := fetch(s1, c1, first, codes.OK)
	raw, err := device.OpenProxy(sealed, key.private, f.machine)
	must(t, err)
	var manifest artifact.Manifest
	must(t, proto.Unmarshal(raw, &manifest))
	rawDigest := sha256.Sum256(raw)
	if !bytes.Equal(rawDigest[:], first.ArtifactSha256) || !proto.Equal(manifest.Desired, first.Desired) {
		t.Fatal("stored artifact does not match the instruction")
	}
	if _, err := s1.ProxyArtifact(f.ctx, f.machine, random(32), &pb.ArtifactRequest{
		ArtifactId: first.ArtifactId, Target: first.Desired.Target, Session: c1.wire,
	}); status.Code(err) != codes.NotFound {
		t.Fatal("a different certificate fetched the artifact")
	}

	// The first endpoint disappears after dispatch. The successor records the
	// original receipt before dispatching anything on the new session.
	s2, c2 := replica()
	fetch(s1, c1, first, codes.NotFound)
	result := verifiedProxyTestResult(first, c1.wire.Epoch)
	ack(s2, c2, result, pb.Disposition_STORED)
	ack(s2, c2, result, pb.Disposition_DUPLICATE)
	forged := proto.Clone(result).(*pb.Result)
	forged.Requested.Revision++
	ack(s2, c2, forged, pb.Disposition_QUARANTINE)
	f.count(1, "SELECT COUNT(*) FROM forward_control WHERE active_revision=revision AND ready_until>UTC_TIMESTAMP(6)")
	second := dispatch(s2, c2)
	if !proto.Equal(second, first) || !bytes.Equal(fetch(s2, c2, second, codes.OK), sealed) {
		t.Fatal("failover changed a published release")
	}
	ack(s2, c2, verifiedProxyTestResult(second, c2.wire.Epoch), pb.Disposition_STORED)
	ack(s2, c2, result, pb.Disposition_SUPERSEDED)

	// A refresh advances the revision before the worker's grant expires.
	f.exec("UPDATE forward_releases SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 15 SECOND WHERE operation_id=?", first.OperationId)
	third := dispatch(s2, c2)
	if third.Desired.Revision != first.Desired.Revision+1 {
		t.Fatal("expiry refresh failed to advance revision")
	}
	fetch(s2, c2, first, codes.NotFound)
	fetch(s2, c2, third, codes.OK)

	// A replaced machine certificate may not fetch a previous key's package.
	replacement, replacementDigest := proxyTestCertificate(t)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,?,?,?,?,?,5,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, replacementDigest[:], f.machine, random(32), replacement.der, random(16), random(32))
	f.cert = replacementDigest[:]
	s3, c3 := replica()
	rotated := dispatch(s3, c3)
	if rotated.Desired.Revision <= third.Desired.Revision {
		t.Fatal("certificate rollover did not advance revision")
	}
	// A delayed receipt for the intermediate version must advance both
	// fields without making the newly requested release ready.
	ack(s3, c3, verifiedProxyTestResult(third, c2.wire.Epoch), pb.Disposition_STORED)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=? AND active_rev=? AND active_digest=? AND desired_rev=?", f.machine, third.Desired.Revision, third.Desired.ContentSha256, rotated.Desired.Revision)
	fetch(s3, c3, third, codes.NotFound)
	cipher := fetch(s3, c3, rotated, codes.OK)
	if _, err := device.OpenProxy(cipher, key.private, f.machine); err == nil {
		t.Fatal("old key decrypted the replacement artifact")
	}
	_, err = device.OpenProxy(cipher, replacement.private, f.machine)
	must(t, err)

	// A migrated release lacks the indexing marker even when still fresh.
	// Refresh it once, then keep the new empty release stable across failover.
	ack(s3, c3, verifiedProxyTestResult(rotated, c3.wire.Epoch), pb.Disposition_STORED)
	f.exec("UPDATE forward_releases SET bindings_indexed=FALSE WHERE operation_id=?", rotated.OperationId)
	refreshed := dispatch(s3, c3)
	if refreshed.Desired.Revision != rotated.Desired.Revision+1 {
		t.Fatal("legacy release did not refresh its binding index")
	}
	s4, c4 := replica()
	if !proto.Equal(refreshed, dispatch(s4, c4)) {
		t.Fatal("indexed empty release was unnecessarily refreshed")
	}
}

type proxyCertificateFixture struct {
	private ed25519.PrivateKey
	der     []byte
}

func proxyTestCertificate(t *testing.T) (proxyCertificateFixture, [32]byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	must(t, err)
	return proxyCertificateFixture{private: priv, der: der}, sha256.Sum256(der)
}

func verifiedProxyTestResult(i *pb.Instruction, epoch uint64) *pb.Result {
	return &pb.Result{
		ReceiptId: random(16), OperationId: i.OperationId, Requested: i.Desired, Active: i.Desired,
		State: pb.ResultState_VERIFIED, CoordinatorEpoch: i.CoordinatorEpoch, ExecutedUnderEpoch: epoch,
		EvidenceSha256: i.Desired.ContentSha256,
		Access: &access.AccessEvidence{
			AccessRevision: i.Desired.Revision, ActiveDigest: i.Desired.ContentSha256,
		},
	}
}

func TestForwardPlanReservesQuotaAndIncludesActiveBinding(t *testing.T) {
	f := newFixture(t)
	project, entitlement, principal, policyID := random(16), random(16), random(16), random(16)
	product, version, order, item, contract := random(16), random(16), random(16), random(16), random(16)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(?,?,'forward')", project, f.org)
	f.exec("INSERT INTO products(id,name,state,sort_order,created_at) VALUES(?, 'forward', 'published', 0, UTC_TIMESTAMP(6))", product)
	f.exec("INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(?,?,1,'{}')", version, product)
	f.exec("INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(?,1,'forward','{\"quota_bytes\":4096}')", version)
	f.exec("INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote) VALUES(?,?,?,?,?,'paid',100,'CNY','{}')", order, f.org, project, random(16), random(32))
	f.exec("INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key) VALUES(?,?,?,?,100,'new')", item, order, project, version)
	f.exec("INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state) VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 MONTH,'active')", contract, project, item, version)
	f.exec("INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state) VALUES(?,?,?,?,1,'forward',1,'active')", entitlement, project, contract, version)
	f.exec("INSERT INTO proxy_realms(id,name,allowed_protocols,revision) VALUES(UNHEX(?), 'edge-local-forward', '[\"http\",\"socks5\"]', 1)", commerce.ForwardRealmID)
	verifier, err := bcrypt.GenerateFromPassword([]byte("forward-test-password"), bcrypt.DefaultCost)
	must(t, err)
	f.exec("INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy) VALUES(?,?,?,'forward',?,?,'{}')", principal, project, entitlement, mustHexID(t, commerce.ForwardRealmID), "forward_test")
	f.exec("INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until) VALUES(?,1,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)", principal, principal, verifier)
	f.exec(`INSERT INTO proxy_policies(id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(?,?,1,'["http","socks5"]','["192.0.2.0/24"]','[]',2,3,800000)`, policyID, principal)
	egressPool, egressAddress := random(16), random(16)
	f.exec("INSERT INTO egress_pools(id,region,name,exclusive_ip) VALUES(?,?,?,FALSE)", egressPool, "local", "shared")
	f.exec("INSERT INTO egress_addresses(id,pool_id,machine_id,ip,state) VALUES(?,?,?,X'C000020A','available')", egressAddress, egressPool, f.machine)
	now := time.Now().UTC().Truncate(time.Second)
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(t, err)
	must(t, prepareForwardAssignmentTx(f.ctx, tx, f.machine, f.org, 1))
	plan, err := forwardPlan(f.ctx, tx, f.machine, 1, 18080, 18081, now, now.Add(time.Minute))
	must(t, err)
	must(t, tx.Commit())
	if len(plan.Access.Grants) != 1 || plan.Access.Grants[0].ReservedUnits != 4096 ||
		len(plan.Access.Upsert) != 1 || !bytes.Equal(plan.Access.Upsert[0].EntitlementId, entitlement) ||
		!bytes.Equal(plan.Access.Upsert[0].AccessPolicyId, policyID) || !bytes.Equal(plan.EgressPolicyRef, egressAddress) ||
		plan.Access.Upsert[0].AccessPolicy == nil || plan.Access.Upsert[0].AccessPolicy.MaxConnections != 2 ||
		plan.Access.Upsert[0].AccessPolicy.MaxDevices != 3 || plan.Access.Upsert[0].AccessPolicy.RateBps != 800000 ||
		len(plan.Access.Upsert[0].AccessPolicy.Sources) != 1 || plan.Access.Upsert[0].AccessPolicy.Sources[0] != "192.0.2.0/24" {
		t.Fatalf("forward plan access = %+v", plan.Access)
	}
}

func TestConnectionLeaseRequiresVerifiedForwardRelease(t *testing.T) {
	f := newFixture(t)
	project, entitlement, principal, policyID := random(16), random(16), random(16), random(16)
	product, version, order, item, contract := random(16), random(16), random(16), random(16), random(16)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(?,?,'lease')", project, f.org)
	f.exec("INSERT INTO products(id,name,state,sort_order,created_at) VALUES(?, 'lease', 'published', 0, UTC_TIMESTAMP(6))", product)
	f.exec("INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(?,?,1,'{}')", version, product)
	f.exec("INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(?,1,'forward','{}')", version)
	f.exec("INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote) VALUES(?,?,?,?,?,'paid',100,'CNY','{}')", order, f.org, project, random(16), random(32))
	f.exec("INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key) VALUES(?,?,?,?,100,'new')", item, order, project, version)
	f.exec("INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state) VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY,'active')", contract, project, item, version)
	f.exec("INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state) VALUES(?,?,?,?,1,'forward',1,'active')", entitlement, project, contract, version)
	f.exec("INSERT INTO proxy_realms(id,name,allowed_protocols,revision) VALUES(UNHEX(?), 'edge-local-forward', '[\"http\",\"socks5\"]', 1)", commerce.ForwardRealmID)
	f.exec("INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy) VALUES(?,?,?,'forward',?,?,'{}')", principal, project, entitlement, mustHexID(t, commerce.ForwardRealmID), "lease_test")
	verifier, err := bcrypt.GenerateFromPassword([]byte("test-lease"), bcrypt.DefaultCost)
	must(t, err)
	f.exec("INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until) VALUES(?,1,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)", principal, principal, verifier)
	f.exec(`INSERT INTO proxy_policies(id,principal_id,revision,protocols,sources,destinations,max_sessions,max_devices,rate_bps)
 VALUES(?,?,1,'["http","socks5"]','[]','[]',2,1,0)`, policyID, principal)
	key, cert := proxyTestCertificate(t)
	f.exec("UPDATE machine_credentials SET cert_digest=?,leaf_der=? WHERE cert_digest=?", cert[:], key.der, f.cert)
	f.cert = cert[:]
	f.exec("INSERT INTO forward_control(id,machine_id,http_port,socks_port) VALUES(1,?,18080,18081)", f.machine)
	service := New(f.db, random(16), nil, time.Second, 15*time.Second)
	session, err := service.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	session.forwardProxy = true
	instruction, err := nextInstruction(service, f, session)
	must(t, err)
	var binding []byte
	must(t, f.db.QueryRow("SELECT binding_digest FROM proxy_lease_bindings WHERE assignment_id=? AND principal_id=? LIMIT 1", f.machine, principal).Scan(&binding))
	request := func(source byte) *pb.ConnectionLeaseRequest {
		return &pb.ConnectionLeaseRequest{Session: session.wire, PrincipalId: principal, AssignmentId: f.machine, BindingDigest: binding,
			SourceDigest: bytes.Repeat([]byte{source}, sha256.Size)}
	}
	if _, err = service.AcquireConnectionLease(f.ctx, f.machine, f.cert, request(1)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("admitted before verification: %v", err)
	}
	ack, err := service.proxyReceipt(f.ctx, session, verifiedProxyTestResult(instruction, session.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatal("forward receipt rejected")
	}
	first, err := service.AcquireConnectionLease(f.ctx, f.machine, f.cert, request(1))
	must(t, err)

	if _, err = service.AcquireConnectionLease(f.ctx, f.machine, f.cert, request(2)); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("different device was admitted: %v", err)
	}
	second, err := service.AcquireConnectionLease(f.ctx, f.machine, f.cert, request(1))
	must(t, err)
	if first.ValidForMs <= 0 || first.ValidForMs > 90000 {
		t.Fatal("invalid server expiry")
	}
	if _, err = service.RenewConnectionLease(f.ctx, f.machine, f.cert, &pb.ConnectionLeaseRenewal{Session: session.wire, LeaseId: first.LeaseId}); err != nil {
		t.Fatal(err)
	}
	if ack, err := service.ReleaseConnectionLease(f.ctx, f.machine, f.cert, &pb.ConnectionLeaseRelease{Session: session.wire, LeaseId: first.LeaseId}); err != nil || !ack.Released {
		t.Fatalf("first release = %#v, %v", ack, err)
	}
	if ack, err := service.ReleaseConnectionLease(f.ctx, f.machine, f.cert, &pb.ConnectionLeaseRelease{Session: session.wire, LeaseId: second.LeaseId}); err != nil || !ack.Released {
		t.Fatalf("second release = %#v, %v", ack, err)
	}
	if _, err = service.AcquireConnectionLease(f.ctx, f.machine, f.cert, request(2)); err != nil {
		t.Fatalf("device slot was not released: %v", err)
	}
}

func mustHexID(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	must(t, err)
	return raw
}
