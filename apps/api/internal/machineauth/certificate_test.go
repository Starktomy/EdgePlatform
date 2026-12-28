package machineauth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func wantCode(t *testing.T, err error, code codes.Code) {
	t.Helper()
	if status.Code(err) != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}
func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
func testKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(random(ed25519.SeedSize)) }

func testCA(t *testing.T, life time.Duration) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	key := testKey()
	now := time.Now().UTC().Truncate(time.Second)
	root := &x509.Certificate{
		Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(life),
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	check(t, err)
	ca, err := x509.ParseCertificate(der)
	check(t, err)
	return ca, key
}

func testCSR(t *testing.T, key any) []byte {
	t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "untrusted", Organization: []string{"admin"}},
		DNSNames:        []string{"untrusted.example.test"},
		ExtraExtensions: []pkix.Extension{{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}},
	}, key)
	check(t, err)
	return csr
}
func enrollment(t *testing.T, token, id []byte, key ed25519.PrivateKey) *pb.Enrollment {
	t.Helper()
	csr := testCSR(t, key)
	return &pb.Enrollment{Token: token, EnrollmentId: id, CsrDer: csr,
		Proof: ed25519.Sign(key, device.EnrollmentProof(token, id, csr))}
}

func TestMachineCertificateProfile(t *testing.T) {
	ca, signer := testCA(t, 3*time.Hour)
	s := New(nil, ca, signer, []string{"local.test:443"})
	id := random(16)
	key := testKey()
	pub, err := requestKey(id, testCSR(t, key))
	check(t, err)
	c, err := s.sign(id, pub)
	check(t, err)
	leaf := c.cert
	if leaf.IsCA || leaf.Subject.CommonName != hex.EncodeToString(id) || len(leaf.Subject.Organization) != 0 ||
		len(leaf.DNSNames) != 0 || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		!bytes.Equal(leaf.PublicKey.(ed25519.PublicKey), pub) || !leaf.NotAfter.Equal(ca.NotAfter) {
		t.Fatal("incorrect client certificate profile")
	}
	want := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2).Unix()
	if s.response(c).RenewAfterUnix != want {
		t.Fatal("incorrect renewal schedule")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: s.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
		t.Fatal("leaf unexpectedly authorized for servers")
	}
	otherCA, otherKey := testCA(t, time.Hour)
	_, err = New(nil, otherCA, otherKey, nil).verify(c.cert.Raw)
	wantCode(t, err, codes.Unauthenticated)
	bad := bytes.Clone(c.cert.Raw)
	bad[len(bad)-1] ^= 1
	_, err = s.verify(bad)
	wantCode(t, err, codes.Unauthenticated)

	expired, k := testCA(t, -time.Minute)
	_, err = New(nil, expired, k, nil).sign(id, pub)
	wantCode(t, err, codes.Unavailable)
	_, err = New(nil, ca, otherKey, nil).sign(id, pub)
	wantCode(t, err, codes.Unavailable)
}

func TestMachineCertificateOverlappingTrust(t *testing.T) {
	oldCA, oldSigner := testCA(t, 3*time.Hour)
	newCA, newSigner := testCA(t, 3*time.Hour)
	id := random(16)
	key := testKey()
	old, err := New(nil, oldCA, oldSigner, nil).sign(id, key.Public().(ed25519.PublicKey))
	check(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(oldCA)
	roots.AddCert(newCA)
	s := NewWithRoots(nil, newCA, roots, newSigner, []string{"local.test:443"})
	verified, err := s.verify(old.cert.Raw)
	check(t, err)
	if !bytes.Equal(verified.digest[:], old.digest[:]) {
		t.Fatal("old verification material changed")
	}
	rotated, err := s.sign(id, key.Public().(ed25519.PublicKey))
	check(t, err)
	if _, err = rotated.cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal("new leaf does not verify against overlapping bundle", err)
	}
	if !bytes.Equal(rotated.cert.RawSubjectPublicKeyInfo, old.cert.RawSubjectPublicKeyInfo) {
		t.Fatal("expected same public key in certificate profile test")
	}

	newOnly := x509.NewCertPool()
	newOnly.AddCert(newCA)
	if _, err = NewWithRoots(nil, newCA, newOnly, newSigner, nil).verify(old.cert.Raw); status.Code(err) != codes.Unauthenticated {
		t.Fatal("retired verification CA remained accepted")
	}
}

func TestMachineRequestValidation(t *testing.T) {
	s := New(nil, nil, nil, nil)
	ctx := t.Context()
	_, err := s.Enroll(ctx, nil)
	wantCode(t, err, codes.InvalidArgument)
	_, err = s.Renew(ctx, nil, nil)
	wantCode(t, err, codes.Unauthenticated)
	_, err = s.Authenticate(ctx, nil)
	wantCode(t, err, codes.Unauthenticated)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	key := testKey()
	corrupt := testCSR(t, key)
	corrupt[len(corrupt)-1] ^= 1
	for _, der := range [][]byte{nil, random(12), random(4097), corrupt, testCSR(t, other)} {
		_, err := requestKey(random(16), der)
		wantCode(t, err, codes.InvalidArgument)
	}
	for _, id := range [][]byte{nil, random(15), random(17), make([]byte, 16)} {
		_, err := s.Enroll(ctx, enrollment(t, random(32), id, key))
		wantCode(t, err, codes.InvalidArgument)
	}
	for _, change := range []func(*pb.Enrollment){
		func(in *pb.Enrollment) { in.Proof[0] ^= 1 },
		func(in *pb.Enrollment) { in.Token[0] ^= 1 },
		func(in *pb.Enrollment) { in.EnrollmentId[0] ^= 1 },
		func(in *pb.Enrollment) { in.CsrDer = testCSR(t, testKey()) },
	} {
		in := enrollment(t, random(32), random(16), key)
		change(in)
		_, err := s.Enroll(ctx, in)
		wantCode(t, err, codes.Unauthenticated)
	}
}
