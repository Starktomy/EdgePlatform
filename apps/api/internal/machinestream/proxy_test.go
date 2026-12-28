package machinestream

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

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
		i, err := s.nextProxyRelease(f.ctx, c)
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
	fetch(s3, c3, third, codes.NotFound)
	cipher := fetch(s3, c3, rotated, codes.OK)
	if _, err := device.OpenProxy(cipher, key.private, f.machine); err == nil {
		t.Fatal("old key decrypted the replacement artifact")
	}
	_, err = device.OpenProxy(cipher, replacement.private, f.machine)
	must(t, err)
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
