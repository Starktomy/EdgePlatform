package cdn

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
)

type fakeACMEIssuer struct {
	certificate issuedCertificate
	clientCount int
}

func (f *fakeACMEIssuer) Issue(
	ctx context.Context,
	_ string,
	present func(context.Context, string) error,
	cleanup func(context.Context) error,
) (issuedCertificate, error) {
	f.clientCount++
	if err := present(ctx, "acme-challenge-value"); err != nil {
		return issuedCertificate{}, err
	}
	if err := cleanup(ctx); err != nil {
		return issuedCertificate{}, err
	}
	return f.certificate, nil
}

func testACMEIssuedCertificate(t *testing.T, domain string) issuedCertificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return issuedCertificate{ChainDER: [][]byte{der}, PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		Fingerprint: sha256.Sum256(der), NotBefore: template.NotBefore, NotAfter: template.NotAfter}
}

func installTestMachineCertificate(t *testing.T, f *fixture, machine string) ed25519.PrivateKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "machine"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	if _, err = rand.Read(digest); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,UNHEX(?),?,?, ?, ?,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, digest, machine, digest, der, make([]byte, 16), make([]byte, 32))
	return private
}

func TestACMEDNS01IssuesStoresAndSealsCertificateMaterial(t *testing.T) {
	f := newFixture(t)
	secret := []byte("01234567890123456789012345678901")
	f.svc = NewWithSecret(f.db, f.resolver, secret)
	provider := &fakeDNSProvider{}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
	machine := f.machine("acme-machine", "enrolled", `["cdn_https_v1"]`)
	machinePrivate := installTestMachineCertificate(t, f, machine)
	oldCertificate := f.certificate("acme-old")
	site := f.verifiedSite("acme-site", "acme.example.test", origin(18092))
	f.place("acme-place", site.Site.ID, machine, oldCertificate.SHA256, "0")
	connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "acme-dns", DNSConnectionInput{
		Zone: "example.test", Provider: "rfc2136",
		Credentials: json.RawMessage(`{"server":"192.0.2.1:53","key_name":"edge","key_secret":"test","algorithm":"hmac-sha256"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	order, err := f.svc.CreateACMEOrder(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, connection.ID, "acme-order-key")
	if err != nil {
		t.Fatal(err)
	}
	issued := testACMEIssuedCertificate(t, "acme.example.test")
	f.svc.issuer = &fakeACMEIssuer{certificate: issued}
	processed, err := f.svc.ProcessACMEOrders(f.ctx, 1)
	if err != nil || processed != 1 {
		t.Fatalf("process = %d, %v", processed, err)
	}
	var state, certificateID string
	if err = f.db.QueryRowContext(f.ctx, `SELECT state,LOWER(HEX(certificate_id)) FROM acme_orders WHERE id=UNHEX(?)`, order.ID).Scan(&state, &certificateID); err != nil {
		t.Fatal(err)
	}
	fingerprint := hex.EncodeToString(issued.Fingerprint[:])
	if state != "issued" || certificateID == "" {
		t.Fatalf("order state=%q certificate=%q", state, certificateID)
	}
	var placementFingerprint string
	if err = f.db.QueryRowContext(f.ctx, `SELECT LOWER(HEX(certificate_sha256)) FROM cdn_placements WHERE site_id=UNHEX(?) AND machine_id=UNHEX(?)`, site.Site.ID, machine).Scan(&placementFingerprint); err != nil {
		t.Fatal(err)
	}
	if placementFingerprint != fingerprint {
		t.Fatalf("placement certificate=%q want %q", placementFingerprint, fingerprint)
	}
	if len(provider.records) != 0 && len(provider.records[0].Data) != 0 {
		t.Fatalf("challenge record was not cleaned up: %+v", provider.records)
	}
	tx, err := f.svc.begin(f.ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	sealed, err := f.svc.sealedCertificateForMachineTx(f.ctx, tx, machine, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	packageRaw, err := device.OpenProxy(sealed, machinePrivate, mustBytes16(machine))
	if err != nil {
		t.Fatal(err)
	}
	var certificatePackage struct {
		Fingerprint string `json:"fingerprint"`
		ChainPEM    []byte `json:"chain_pem"`
		PrivatePEM  []byte `json:"private_key_pem"`
	}
	if json.Unmarshal(packageRaw, &certificatePackage) != nil || certificatePackage.Fingerprint != fingerprint ||
		len(certificatePackage.PrivatePEM) == 0 || len(certificatePackage.ChainPEM) == 0 {
		t.Fatalf("sealed package = %+v", certificatePackage)
	}
}
