package machinestream

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/provision"
	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/device"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

type provisionTestData struct {
	staff, customer      string
	project, entitlement string
}

func seedProvisionTenant(t *testing.T, f *fixture) provisionTestData {
	t.Helper()
	data := provisionTestData{staff: hex.EncodeToString(random(16)), customer: hex.EncodeToString(random(16))}
	data.project = hex.EncodeToString(random(16))
	data.entitlement = hex.EncodeToString(random(16))
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)`, data.staff, data.staff+"@example.test")
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(?,UNHEX(?),'staff','proxy',UNHEX('00000000000000000000000000000000'))`, random(16), data.staff)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, data.customer, data.customer+"@example.test")
	f.exec(`INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),?, 'default')`, data.project, f.org)
	f.exec(`INSERT INTO memberships(org_id,user_id,role_key) VALUES(?,UNHEX(?),'owner')`, f.org, data.customer)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(?,UNHEX(?),UNHEX(?),'owner')`, f.org, data.project, data.customer)
	product, version, order, item, contract := hex.EncodeToString(random(16)), hex.EncodeToString(random(16)), hex.EncodeToString(random(16)), hex.EncodeToString(random(16)), hex.EncodeToString(random(16))
	f.exec(`INSERT INTO products(id,name,state,sort_order,created_at) VALUES(UNHEX(?),'proxy','published',0,UTC_TIMESTAMP(6))`, product)
	f.exec(`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(UNHEX(?),UNHEX(?),1,'{}')`, version, product)
	f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(UNHEX(?),1,'subscription','{}')`, version)
	f.exec(`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(UNHEX(?),?,UNHEX(?),?,?,'paid',100,'CNY','{}')`, order, f.org, data.project,
		hex.EncodeToString(random(16)), random(32))
	f.exec(`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),100,'new')`, item, order, data.project, version)
	f.exec(`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6)+INTERVAL 1 DAY,'active')`, contract, data.project, item, version)
	f.exec(`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,'subscription',1,'active')`, data.entitlement, data.project, contract, version)
	return data
}

func installMachineCert(t *testing.T, f *fixture) ed25519.PrivateKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	must(t, err)
	publicDigest := sha256.Sum256(public)
	f.exec(`UPDATE machine_credentials SET leaf_der=?,public_key_digest=? WHERE cert_digest=? AND machine_id=?`,
		der, publicDigest[:], f.cert, f.machine)
	f.exec(`UPDATE machines SET org_id=UNHEX(?),capabilities='["singbox_v1"]' WHERE id=?`, provision.PlatformScopeID, f.machine)
	return private
}

func verifiedSingboxResult(i *pb.Instruction, epoch uint64) *pb.Result {
	return &pb.Result{
		ReceiptId: random(16), OperationId: i.OperationId, Requested: i.Desired, Active: i.Desired,
		State: pb.ResultState_VERIFIED, ErrorCode: "", CoordinatorEpoch: i.CoordinatorEpoch,
		ExecutedUnderEpoch: epoch, EvidenceSha256: i.Desired.ContentSha256,
		Access: &access.AccessEvidence{AccessRevision: i.Desired.Revision, ActiveDigest: i.Desired.ContentSha256},
	}
}

func TestSingboxPublishDispatchReceiptAndSubscriptionReadiness(t *testing.T) {
	t.Run("v1", func(t *testing.T) { exerciseSingboxRelease(t, false) })
	t.Run("v114", func(t *testing.T) { exerciseSingboxRelease(t, true) })
}

func exerciseSingboxRelease(t *testing.T, extended bool) {
	f := newFixture(t)
	data := seedProvisionTenant(t, f)
	private := installMachineCert(t, f)
	options := json.RawMessage(`{}`)
	wantSchema := uint32(1)
	if extended {
		options = json.RawMessage(`{"multiplex_enabled":true}`)
		f.exec(`UPDATE machines SET capabilities='["singbox_v1","singbox_v114"]' WHERE id=?`, f.machine)
		wantSchema = policy.SingBox114Schema
	}
	secret := bytes.Repeat([]byte{0x73}, 32)
	subSvc, err := subscription.New(f.db, secret)
	must(t, err)
	issued, err := subSvc.CreateSubscription(f.ctx, data.customer, data.project, "sub-create",
		subscription.CreateInput{EntitlementID: data.entitlement, Name: "primary", Format: "sing-box"})
	must(t, err)
	if issued.ID == "" || issued.Value == "" {
		t.Fatal("subscription not issued")
	}
	prov, err := provision.New(f.db, secret)
	must(t, err)
	service, err := prov.CreateService(f.ctx, data.staff, "svc-create", provision.CreateServiceInput{
		Name: "vless-primary", Protocol: "vless", MinReady: 1, TemplateID: hex.EncodeToString(random(16)),
		LinkTransport: "tcp", SecurityMode: "none", ClientOptions: options,
	})
	must(t, err)
	endpoint, err := prov.CreateEndpoint(f.ctx, data.staff, "ep-create", provision.CreateEndpointInput{
		ServiceID: service.ID, Host: "127.0.0.1", Port: 443, MachineID: hex.EncodeToString(f.machine),
		ListenAddress: "127.0.0.1", ListenPort: 18443, Weight: 2,
	})
	must(t, err)
	group, err := prov.CreateGroup(f.ctx, data.staff, "group-create", provision.CreateGroupInput{
		Name: "global", Region: "local", EndpointIDs: []string{endpoint.ID},
	})
	must(t, err)
	_, err = prov.GrantRight(f.ctx, data.staff, data.entitlement, "grant-create", provision.GrantRightInput{GroupID: group.ID})
	must(t, err)
	status, err := prov.PublishRelease(f.ctx, data.staff, hex.EncodeToString(f.machine), "release-create", provision.ReleaseInput{ExpiresInSeconds: 15})
	must(t, err)
	if status.Revision != "1" || status.State != "pending" {
		t.Fatalf("status = %+v", status)
	}

	svc := NewWithSecret(f.db, random(16), nil, 2*time.Second, 30*time.Second, secret)
	c, err := svc.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	c.singbox = true
	if extended {
		// A worker rollback after staging must suppress both polling and
		// direct redispatch of the existing encrypted release.
		must(t, svc.saveCapabilities(f.ctx, c, []string{"singbox_v1"}))
		work, err := svc.pendingTasks(f.ctx, c)
		must(t, err)
		blocked, err := svc.nextSingboxRelease(f.ctx, c)
		must(t, err)
		if work.singbox || blocked != nil {
			t.Fatal("a downgraded worker was offered an extended snapshot")
		}
		must(t, svc.saveCapabilities(f.ctx, c, []string{"singbox_v1", policy.SingBox114Capability}))
		c.singbox114 = true
	}
	first, err := nextInstruction(svc, f, c)
	must(t, err)
	if first == nil || first.Desired.Revision != 1 || first.CoordinatorEpoch != c.wire.Epoch ||
		first.Desired.Target.Module != pb.Module_PROXY {
		t.Fatalf("first instruction = %+v", first)
	}
	sealed, err := svc.ProxyArtifact(f.ctx, f.machine, f.cert, &pb.ArtifactRequest{
		ArtifactId: first.ArtifactId, Session: c.wire, Target: first.Desired.Target,
	})
	must(t, err)
	plain, err := device.OpenProxy(sealed, private, f.machine)
	must(t, err)
	if digest := sha256.Sum256(plain); !bytes.Equal(digest[:], first.ArtifactSha256) {
		t.Fatal("manifest digest mismatch")
	}
	var manifest artifact.Manifest
	must(t, proto.Unmarshal(plain, &manifest))
	if manifest.SchemaVersion != wantSchema {
		t.Fatalf("manifest version %d, want %d", manifest.SchemaVersion, wantSchema)
	}
	plan := manifest.GetProxy()
	if plan == nil || len(plan.Inbounds) != 1 || plan.Inbounds[0].Protocol != "vless" ||
		plan.Inbounds[0].Listener.Port != 18443 || plan.Access == nil || len(plan.Access.Upsert) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	binding := plan.Access.Upsert[0]
	if hex.EncodeToString(binding.PrincipalId) != issued.ID || binding.GetProtocol().GetProtocol() != "vless" ||
		len(binding.EndpointIds) != 1 {
		t.Fatalf("binding = %+v", binding)
	}
	if _, err := subSvc.RenderToken(f.ctx, issued.Value); err == nil {
		t.Fatal("subscription became ready before verified receipt")
	}

	result := verifiedSingboxResult(first, c.wire.Epoch)
	ack, err := svc.proxyReceipt(f.ctx, c, result)
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("disposition = %v", ack.GetReceiptAck().GetDisposition())
	}
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=? AND module=4 AND desired_rev=1 AND active_rev=1 AND state='active'", f.machine)
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND revision=1 AND active_revision=1 AND ready_until>UTC_TIMESTAMP(6)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM proxy_endpoint_targets WHERE assignment_id=? AND ready_until>UTC_TIMESTAMP(6)", f.machine)
	f.count(1, "SELECT COUNT(*) FROM proxy_endpoints WHERE published_revision=1")

	rendered, err := subSvc.RenderToken(f.ctx, issued.Value)
	must(t, err)
	var config map[string]any
	must(t, json.Unmarshal(rendered, &config))
	outbounds := config["outbounds"].([]any)
	if len(outbounds) != 1 || outbounds[0].(map[string]any)["type"] != "vless" {
		t.Fatalf("rendered config = %s", rendered)
	}
	if uuid := outbounds[0].(map[string]any)["uuid"].(string); uuid != string(binding.GetProtocol().GetSealedMaterial()) {
		t.Fatal("client UUID differs from worker material")
	}

	dup, err := svc.proxyReceipt(f.ctx, c, result)
	must(t, err)
	if dup.GetReceiptAck().GetDisposition() != pb.Disposition_DUPLICATE {
		t.Fatalf("duplicate disposition = %v", dup.GetReceiptAck().GetDisposition())
	}

	// A fresh minimum-TTL release must survive the immediate poll after
	// acknowledgement. Its renewal window is five seconds.
	for range 2 {
		next, err := nextInstruction(svc, f, c)
		must(t, err)
		if next != nil {
			t.Fatal("fresh 15-second lease renewed immediately")
		}
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_releases WHERE machine_id=?", f.machine)

	// A failed next release keeps old active revision but clears readiness.
	status, err = prov.PublishRelease(f.ctx, data.staff, hex.EncodeToString(f.machine), "release-2", provision.ReleaseInput{ExpiresInSeconds: 120})
	must(t, err)
	if status.Revision != "2" {
		t.Fatalf("second status = %+v", status)
	}
	second, err := nextInstruction(svc, f, c)
	must(t, err)
	if second == nil || second.Desired.Revision != 2 {
		t.Fatalf("second instruction = %+v", second)
	}
	failed := &pb.Result{
		ReceiptId: random(16), OperationId: second.OperationId, Requested: second.Desired,
		State: pb.ResultState_FAILED, ErrorCode: "listen_failed", CoordinatorEpoch: second.CoordinatorEpoch,
		ExecutedUnderEpoch: c.wire.Epoch,
	}
	ack, err = svc.proxyReceipt(f.ctx, c, failed)
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("failed disposition = %v", ack.GetReceiptAck().GetDisposition())
	}
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=? AND module=4 AND desired_rev=2 AND active_rev=1 AND state='degraded'", f.machine)
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND active_revision=1 AND ready_until IS NULL", f.machine)
	if _, err := subSvc.RenderToken(f.ctx, issued.Value); err == nil {
		t.Fatal("failed release still rendered as ready")
	}

	// Age the failed receipt so the dispatcher retries with revision 3.
	f.exec("UPDATE singbox_releases SET received_at=UTC_TIMESTAMP(6)-INTERVAL 6 SECOND WHERE operation_id=?", second.OperationId)
	third, err := nextInstruction(svc, f, c)
	must(t, err)
	if third == nil || third.Desired.Revision != 3 || third.CoordinatorEpoch != c.wire.Epoch {
		t.Fatalf("retry instruction = %+v", third)
	}
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND revision=3 AND active_revision=1", f.machine)
	ack, err = svc.proxyReceipt(f.ctx, c, verifiedSingboxResult(third, c.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("retry disposition = %v", ack.GetReceiptAck().GetDisposition())
	}
	if _, err := subSvc.RenderToken(f.ctx, issued.Value); err != nil {
		t.Fatalf("retry did not restore readiness: %v", err)
	}

	// Near-expiry releases advance automatically and keep the same snapshot shape.
	f.exec("UPDATE singbox_releases SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 10 SECOND WHERE machine_id=? AND revision=3", f.machine)
	fourth, err := nextInstruction(svc, f, c)
	must(t, err)
	if fourth == nil || fourth.Desired.Revision != 4 || fourth.CoordinatorEpoch != c.wire.Epoch {
		t.Fatalf("refresh instruction = %+v", fourth)
	}
	ack, err = svc.proxyReceipt(f.ctx, c, verifiedSingboxResult(fourth, c.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("refresh disposition = %v", ack.GetReceiptAck().GetDisposition())
	}

	// Identity rotation immediately invalidates the ready state and stages a
	// new generation; the next verified receipt restores readiness.
	rotated, err := subSvc.RotateSubscription(f.ctx, data.customer, data.project, "sub-rotate", issued.ID, true)
	must(t, err)
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND revision=5 AND active_revision=4", f.machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=? AND desired_rev=5 AND active_rev=4", f.machine)
	if _, err := subSvc.RenderToken(f.ctx, rotated.Value); err == nil {
		t.Fatal("rotated subscription became ready before the new plan was verified")
	}
	fifth, err := nextInstruction(svc, f, c)
	must(t, err)
	if fifth == nil || fifth.Desired.Revision != 5 || fifth.CoordinatorEpoch != c.wire.Epoch {
		t.Fatalf("rotation instruction = %+v", fifth)
	}
	sealed, err = svc.ProxyArtifact(f.ctx, f.machine, f.cert, &pb.ArtifactRequest{
		ArtifactId: fifth.ArtifactId, Session: c.wire, Target: fifth.Desired.Target,
	})
	must(t, err)
	plain, err = device.OpenProxy(sealed, private, f.machine)
	must(t, err)
	manifest = artifact.Manifest{}
	must(t, proto.Unmarshal(plain, &manifest))
	if got := manifest.GetProxy().Access.Upsert[0].Generation; got != 2 {
		t.Fatalf("rotated worker generation = %d", got)
	}
	ack, err = svc.proxyReceipt(f.ctx, c, verifiedSingboxResult(fifth, c.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("rotation disposition = %v", ack.GetReceiptAck().GetDisposition())
	}
	rendered, err = subSvc.RenderToken(f.ctx, rotated.Value)
	must(t, err)
	must(t, json.Unmarshal(rendered, &config))
	if uuid := config["outbounds"].([]any)[0].(map[string]any)["uuid"].(string); uuid == string(binding.GetProtocol().GetSealedMaterial()) {
		t.Fatal("rotated UUID did not change")
	}

	// Revocation advances the release and sends a persistent deny watermark.
	must(t, subSvc.RevokeSubscription(f.ctx, data.customer, data.project, "sub-revoke", issued.ID))
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND revision=6 AND active_revision=5", f.machine)
	sixth, err := nextInstruction(svc, f, c)
	must(t, err)
	if sixth == nil || sixth.Desired.Revision != 6 {
		t.Fatalf("revocation instruction = %+v", sixth)
	}
	sealed, err = svc.ProxyArtifact(f.ctx, f.machine, f.cert, &pb.ArtifactRequest{
		ArtifactId: sixth.ArtifactId, Session: c.wire, Target: sixth.Desired.Target,
	})
	must(t, err)
	plain, err = device.OpenProxy(sealed, private, f.machine)
	must(t, err)
	manifest = artifact.Manifest{}
	must(t, proto.Unmarshal(plain, &manifest))
	if len(manifest.GetProxy().Access.Upsert) != 0 || len(manifest.GetProxy().Access.Revoke) != 1 ||
		manifest.GetProxy().Access.Revoke[0].DenyThroughGeneration != 2 || !manifest.GetProxy().Access.Revoke[0].CloseExisting {
		t.Fatalf("revocation snapshot = %+v", manifest.GetProxy().Access)
	}
	ack, err = svc.proxyReceipt(f.ctx, c, verifiedSingboxResult(sixth, c.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("revocation disposition = %v", ack.GetReceiptAck().GetDisposition())
	}

	// Recreating the subscription invalidates the active machine again; a new
	// plan must restore admission before the new token can render.
	recreated, err := subSvc.CreateSubscription(f.ctx, data.customer, data.project, "sub-recreate",
		subscription.CreateInput{EntitlementID: data.entitlement, Name: "recreated", Format: "sing-box"})
	must(t, err)
	f.count(1, "SELECT COUNT(*) FROM singbox_controls WHERE machine_id=? AND revision=7 AND active_revision=6", f.machine)
	f.count(1, "SELECT COUNT(*) FROM assignments WHERE machine_id=? AND desired_rev=7 AND active_rev=6", f.machine)
	if _, err := subSvc.RenderToken(f.ctx, recreated.Value); err == nil {
		t.Fatal("recreated subscription became ready before its plan was verified")
	}
	seventh, err := nextInstruction(svc, f, c)
	must(t, err)
	if seventh == nil || seventh.Desired.Revision != 7 {
		t.Fatalf("recreated instruction = %+v", seventh)
	}
	sealed, err = svc.ProxyArtifact(f.ctx, f.machine, f.cert, &pb.ArtifactRequest{
		ArtifactId: seventh.ArtifactId, Session: c.wire, Target: seventh.Desired.Target,
	})
	must(t, err)
	plain, err = device.OpenProxy(sealed, private, f.machine)
	must(t, err)
	manifest = artifact.Manifest{}
	must(t, proto.Unmarshal(plain, &manifest))
	if len(manifest.GetProxy().Access.Upsert) != 1 ||
		hex.EncodeToString(manifest.GetProxy().Access.Upsert[0].PrincipalId) != recreated.ID {
		t.Fatal("recreated principal missing from compiled plan")
	}
	ack, err = svc.proxyReceipt(f.ctx, c, verifiedSingboxResult(seventh, c.wire.Epoch))
	must(t, err)
	if ack.GetReceiptAck().GetDisposition() != pb.Disposition_STORED {
		t.Fatalf("recreated disposition = %v", ack.GetReceiptAck().GetDisposition())
	}
	if _, err := subSvc.RenderToken(f.ctx, recreated.Value); err != nil {
		t.Fatalf("recreated subscription did not render: %v", err)
	}

	if extended {
		// Roll back a live worker to singbox_v1 and trigger an unstaged
		// control revision bump (e.g. subscription rotation). nextTask must
		// withhold cleanly without returning an error or hot-looping.
		must(t, svc.saveCapabilities(f.ctx, c, []string{"singbox_v1"}))
		c.singbox114 = false
		c.singboxWithheldRev = 0
		c.proxyPending = nil
		if _, err := subSvc.RotateSubscription(f.ctx, data.customer, data.project, "sub-rotate-rollback", recreated.ID, true); err != nil {
			t.Fatal(err)
		}
		frame, err := svc.nextTask(f.ctx, c)
		if err != nil || frame != nil {
			t.Fatalf("rolled-back worker got frame=%v err=%v, want nil, nil", frame, err)
		}
		if c.singboxWithheldRev != 8 {
			t.Fatalf("singboxWithheldRev = %d, want 8", c.singboxWithheldRev)
		}
		work, err := svc.pendingTasks(f.ctx, c)
		must(t, err)
		if work.singbox {
			t.Fatal("pendingTasks still reports singbox work for withheld revision")
		}
		// Re-enabling singbox_v114 on a fresh session dispatches revision 8.
		c2, err := svc.acquire(f.ctx, f.machine, f.cert)
		must(t, err)
		c2.singbox = true
		must(t, svc.saveCapabilities(f.ctx, c2, []string{"singbox_v1", policy.SingBox114Capability}))
		c2.singbox114 = true
		eighth, err := nextInstruction(svc, f, c2)
		must(t, err)
		if eighth == nil || eighth.Desired.Revision != 8 {
			t.Fatalf("re-upgraded instruction = %+v, want rev 8", eighth)
		}
	}
}
