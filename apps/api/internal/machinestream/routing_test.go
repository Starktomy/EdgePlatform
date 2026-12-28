package machinestream

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/routing"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func installRoutingCertificate(t *testing.T, f *fixture) ed25519.PrivateKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hex.EncodeToString(f.machine)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	must(t, err)
	f.exec("UPDATE machine_credentials SET leaf_der=? WHERE machine_id=? AND cert_digest=?", der, f.machine, f.cert)
	return private
}

func routingStaff(t *testing.T, f *fixture, label string) string {
	t.Helper()
	id := random(16)
	f.exec(`INSERT INTO identities(id,audience,email_key,password_hash,auth_epoch,state)
 VALUES(?,'staff',?,X'00',1,'active')`, id, []byte(label+"@routing.test"))
	f.exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(?,?,'staff','network',UNHEX(REPEAT('00',16)))`, random(16), id)
	return hex.EncodeToString(id)
}

func TestRoutingReleaseSealsDispatchesAndCommits(t *testing.T) {
	f := newFixture(t)
	private := installRoutingCertificate(t, f)
	secret := bytes.Repeat([]byte{7}, 32)
	svc, err := routing.New(f.db, secret)
	must(t, err)
	author, reviewer1, reviewer2 := routingStaff(t, f, "author"), routingStaff(t, f, "one"), routingStaff(t, f, "two")
	if _, err = svc.AuthorizePrefix(f.ctx, reviewer1, routing.PrefixAuthorizationInput{Prefix: "2001:db8:100::/48",
		OriginASN: 64512, MaxLen: 128, Purpose: "test", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	config := routing.Config{Enabled: true, BGPEnabled: true, LocalASN: 64512, RouterID: "192.0.2.1", FIBMode: "none",
		OriginPrefixes: []string{"2001:db8:100::/48"}, Peers: []routing.PeerConfig{{PeerASN: 64513,
			LocalIP: "2001:db8:2::1", PeerIP: "2001:db8:2::2", Multihop: 2, MaxPrefixes: 100000,
			Password: "not-in-api", ImportPrefixes: []string{"2001:db8::/32"}}}}
	change, err := svc.CreateChange(f.ctx, author, "change", hex.EncodeToString(f.machine), config, time.Hour)
	must(t, err)
	if _, err = svc.ApproveChange(f.ctx, reviewer1, change.ID, change.Digest, "approve", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.ApproveChange(f.ctx, reviewer2, change.ID, change.Digest, "approve", "reviewed"); err != nil {
		t.Fatal(err)
	}
	release, err := svc.PublishRelease(f.ctx, reviewer1, "release", change.ID, routing.ReleaseInput{Digest: change.Digest, ExpiresInSeconds: 300})
	must(t, err)
	if release.State != "pending" {
		t.Fatalf("release = %+v", release)
	}

	stream := NewWithSecret(f.db, random(16), nil, 2*time.Second, 30*time.Second, secret)
	c, err := stream.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	c.routing = true
	instruction, err := stream.nextRoutingRelease(f.ctx, c)
	must(t, err)
	if instruction == nil || instruction.Desired.Target.Module != pb.Module_ROUTING || instruction.Desired.Revision != 1 ||
		instruction.Routing == nil || len(instruction.ArtifactSha256) != 32 {
		t.Fatalf("instruction = %+v", instruction)
	}
	request := &pb.ArtifactRequest{ArtifactId: instruction.ArtifactId, Target: instruction.Desired.Target, Session: c.wire}
	sealed, err := stream.RoutingArtifact(f.ctx, f.machine, f.cert, request)
	must(t, err)
	plain, err := device.OpenProxy(sealed, private, f.machine)
	must(t, err)
	digest := sha256.Sum256(plain)
	if !bytes.Equal(digest[:], instruction.ArtifactSha256) {
		t.Fatal("sealed artifact digest mismatch")
	}
	manifest := new(artifact.Manifest)
	must(t, proto.Unmarshal(plain, manifest))
	if manifest.GetRouting() == nil || len(manifest.GetRouting().Peers) != 1 || manifest.GetRouting().Peers[0].Password != "not-in-api" {
		t.Fatalf("manifest = %+v", manifest)
	}
	wrong := proto.Clone(request).(*pb.ArtifactRequest)
	wrong.Target.AssignmentId = random(16)
	if _, err = stream.RoutingArtifact(f.ctx, f.machine, f.cert, wrong); status.Code(err) != codes.NotFound {
		t.Fatalf("wrong assignment accepted: %v", err)
	}
	// Reconnect before receipt delivery with the same certificate.
	previousRequest := proto.Clone(request).(*pb.ArtifactRequest)
	c, err = stream.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	c.routing = true
	replayed, err := stream.nextRoutingRelease(f.ctx, c)
	must(t, err)
	if !proto.Equal(replayed, instruction) {
		t.Fatal("reconnect changed the immutable instruction")
	}
	if _, err := stream.RoutingArtifact(f.ctx, f.machine, f.cert, previousRequest); status.Code(err) != codes.NotFound {
		t.Fatalf("stale session fetched the routing artifact: %v", err)
	}
	request.Session = c.wire
	retried, err := stream.RoutingArtifact(f.ctx, f.machine, f.cert, request)
	must(t, err)
	if !bytes.Equal(retried, sealed) {
		t.Fatal("changed sealed artifact on reconnect")
	}
	result := &pb.Result{ReceiptId: random(16), OperationId: instruction.OperationId, Requested: instruction.Desired,
		Active: instruction.Desired, State: pb.ResultState_VERIFIED, EvidenceSha256: instruction.Desired.ContentSha256,
		ExecutedUnderEpoch: c.wire.Epoch, CoordinatorEpoch: instruction.CoordinatorEpoch}
	ack, err := stream.routingReceipt(f.ctx, c, result)
	must(t, err)
	if ack.GetReceiptAck().Disposition != pb.Disposition_STORED {
		t.Fatalf("ack = %+v", ack)
	}
	f.count(1, `SELECT active_rev FROM assignments WHERE machine_id=? AND module=2 AND state='active'`, f.machine)
	var state string
	must(t, f.db.QueryRowContext(f.ctx, `SELECT state FROM change_sets WHERE id=UNHEX(?)`, change.ID).Scan(&state))
	sample := telemetrySample(c.wire, random(16), 1)
	sample.Health = append(sample.Health, &pb.Health{Module: pb.Module_ROUTING, Reachable: true, Ready: true, BuildId: "router", Active: instruction.Desired,
		LastProbeUnixMs: sample.SampledAtUnixMs, BirdFibCount: 51, KernelFibCount: 51, MultipathRouteCount: 2, RoutingPeers: []*pb.RoutingPeerSample{
			{PeerId: manifest.GetRouting().Peers[0].Id, State: "established", AcceptedCount: 120, ExportedCount: 1, KernelExportedCount: 51},
			{PeerId: random(16), State: "active", KernelExportedCount: 51},
		}})
	_, err = stream.ReportTelemetry(f.ctx, f.machine, f.cert, sample)
	must(t, err)
	f.count(1, "SELECT COUNT(*) FROM route_observations")
	f.count(3, "SELECT COUNT(*) FROM machine_worker_health")
	health, err := svc.Health(f.ctx, reviewer1)
	must(t, err)
	if len(health) != 1 || !health[0].WorkerReady || health[0].ReleaseState != "verified" || health[0].FIBCount != 51 ||
		len(health[0].Peers) != 1 || health[0].Peers[0].AcceptedCount != 120 {
		t.Fatalf("routing health: %+v", health)
	}
	if state != "committed" {
		t.Fatalf("change state = %q", state)
	}
	ack, err = stream.routingReceipt(f.ctx, c, result)
	must(t, err)
	if ack.GetReceiptAck().Disposition != pb.Disposition_DUPLICATE {
		t.Fatalf("duplicate ack = %+v", ack)
	}
	c, err = stream.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	c.routing = true
	if retry, err := stream.nextRoutingRelease(f.ctx, c); err != nil || retry != nil {
		t.Fatalf("redispatched terminal revision: %v, %v", retry, err)
	}
	health, err = svc.Health(f.ctx, reviewer1)
	must(t, err)
	if len(health) != 1 || health[0].Lifecycle != "online" || !health[0].Verified || health[0].WorkerReady ||
		health[0].WorkerReachable || health[0].ReasonCode != "awaiting_probe" || len(health[0].Peers) != 1 ||
		health[0].Peers[0].State != "unknown" || health[0].Peers[0].SampledAt == "" {
		t.Fatalf("reconnect reused old routing readiness: %+v", health)
	}
	f.count(1, "SELECT COUNT(*) FROM route_observations")
	f.count(2, "SELECT COUNT(*) FROM machine_worker_health WHERE module IN (3,4) AND reachable=1")
	sample.Sequence++
	sample.SampledAtUnixMs++
	sample.Health[2].LastProbeUnixMs = sample.SampledAtUnixMs
	if _, err := stream.ReportTelemetry(f.ctx, f.machine, f.cert, sample); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("superseded probe result = %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_worker_health WHERE module=2 AND reachable=0 AND ready=0")
	f.count(1, "SELECT COUNT(*) FROM route_observations")
	sample.Session = c.wire
	_, err = stream.ReportTelemetry(f.ctx, f.machine, f.cert, sample)
	must(t, err)
	health, err = svc.Health(f.ctx, reviewer1)
	must(t, err)
	if len(health) != 1 || !health[0].WorkerReady || health[0].FIBCount != 51 || health[0].ReasonCode != "" {
		t.Fatalf("new probe failed to restore readiness: %+v", health)
	}
}
