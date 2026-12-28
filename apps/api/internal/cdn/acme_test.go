package cdn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"golang.org/x/crypto/acme"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
	if _, err = f.svc.PublishRelease(WithRequestID(f.ctx, mustID(t)), f.staff, machine, "initial-site", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	provider.records = []storedDNSRecord{{Name: "_acme-challenge.acme.example.test", Type: "TXT", TTL: 3600, Data: []string{"unrelated"}}}
	order, err := f.svc.CreateACMEOrder(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, connection.ID, "acme-order-key")
	if err != nil {
		t.Fatal(err)
	}
	issued := testACMEIssuedCertificate(t, "acme.example.test")
	f.svc.issuer = &fakeACMEIssuer{certificate: issued}
	// A previous owner died after taking the order.
	f.exec(`UPDATE acme_orders SET state='validating',lease_id=RANDOM_BYTES(16),retry_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE id=UNHEX(?)`, order.ID)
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
	plan := f.manifest(machine, 2)
	if len(plan.Sites) != 1 || !bytes.Equal(plan.Sites[0].CertificateSha256, issued.Fingerprint[:]) || len(plan.Sites[0].SealedCertificateRef) == 0 {
		t.Fatal("certificate was not delivered to the published snapshot")
	}
	if len(provider.records) != 1 || len(provider.records[0].Data) != 1 || provider.records[0].Data[0] != "unrelated" || provider.records[0].TTL != 3600 {
		t.Fatalf("challenge record was not cleaned up: %+v", provider.records)
	}
	tx, err := f.svc.begin(f.ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	sealed, err := f.svc.sealedCertificateForMachineTx(f.ctx, tx, machine, site.Site.ID, fingerprint, []string{"acme.example.test"})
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
		t.Fatal("invalid sealed package")
	}

	if _, err = f.svc.sealedCertificateForMachineTx(f.ctx, tx, machine, mustID(t), fingerprint, []string{"acme.example.test"}); err == nil {
		t.Fatal("managed certificate escaped its bound site")
	}
	tx.Rollback()
	f.exec(`UPDATE certificates SET not_before=UTC_TIMESTAMP(6)-INTERVAL 80 DAY,not_after=UTC_TIMESTAMP(6)+INTERVAL 10 DAY WHERE id=UNHEX(?)`, certificateID)
	for i := 0; i < 2; i++ {
		if err = f.svc.scheduleRenewals(f.ctx, 5); err != nil {
			t.Fatal(err)
		}
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='pending'")
	issuer := &fakeACMEIssuer{certificate: testACMEIssuedCertificate(t, "acme.example.test")}
	f.svc.issuer = issuer
	f.exec(`UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)`, machine)
	if n, err := f.svc.ProcessACMEOrders(f.ctx, 2); n != 1 || err == nil {
		t.Fatalf("missing machine key: %d, %v", n, err)
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE delivery_pending=TRUE AND state='issued'")
	f.exec(`UPDATE machine_credentials SET revoked_at=NULL WHERE machine_id=UNHEX(?)`, machine)
	f.exec(`UPDATE acme_orders SET retry_at=NULL WHERE delivery_pending=TRUE`)
	if n, err := f.svc.ProcessACMEOrders(f.ctx, 2); n != 0 || err != nil || issuer.clientCount != 1 {
		t.Fatalf("retry %d calls %d error %v", n, issuer.clientCount, err)
	}
	if !bytes.Equal(f.manifest(machine, 3).Sites[0].CertificateSha256, issuer.certificate.Fingerprint[:]) {
		t.Fatal("renewal not published")
	}
}

func TestRealACMEClientDNS01(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprintf("reject-%v", reject), func(t *testing.T) {
			secret := []byte("01234567890123456789012345678901")
			issuer := newACMEIssuer(secret).(*acmeAuthority)
			other := newACMEIssuer(secret).(*acmeAuthority)
			if !issuer.key.Equal(other.key) {
				t.Fatal("unstable account key")
			}
			want, err := (&acme.Client{Key: issuer.key}).DNS01ChallengeRecord("fixturetoken")
			if err != nil {
				t.Fatal(err)
			}
			resolver := &fakeResolver{}
			issuer.resolver = resolver
			var accepted atomic.Bool
			var certificate atomic.Value
			var nonce atomic.Uint64
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := "http://" + r.Host
				w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce%08d", nonce.Add(1)))
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/directory":
					fmt.Fprintf(w, `{"newNonce":"%s/nonce","newAccount":"%s/account","newOrder":"%s/new"}`, base, base, base)
				case "/nonce":
					w.WriteHeader(200)
				case "/account":
					w.Header().Set("Location", base+"/acct/1")
					w.WriteHeader(http.StatusCreated)
					fmt.Fprint(w, `{"status":"valid"}`)
				case "/new", "/order":
					w.Header().Set("Location", base+"/order")
					state := "ready"
					if r.URL.Path == "/new" {
						state = "pending"
						w.WriteHeader(http.StatusCreated)
					}
					fmt.Fprintf(w, `{"status":"%s","authorizations":["%s/auth"],"finalize":"%s/finalize"}`, state, base, base)
				case "/auth":
					state := "pending"
					if accepted.Load() {
						state = "valid"
					}
					fmt.Fprintf(w, `{"identifier":{"type":"dns","value":"site.example"},"status":"%s","challenges":[{"type":"dns-01","url":"%s/challenge","token":"fixturetoken"}]}`, state, base)
				case "/challenge":
					if reject {
						http.Error(w, "challenge rejected", 400)
						return
					}
					accepted.Store(true)
					fmt.Fprint(w, `{"type":"dns-01","status":"valid"}`)
				case "/finalize":
					var envelope struct{ Payload string }
					var req struct{ CSR string }
					if json.NewDecoder(r.Body).Decode(&envelope) != nil {
						http.Error(w, "JWS", 400)
						return
					}
					raw, _ := base64.RawURLEncoding.DecodeString(envelope.Payload)
					if json.Unmarshal(raw, &req) != nil {
						http.Error(w, "payload", 400)
						return
					}
					der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
					csr, err := x509.ParseCertificateRequest(der)
					if err != nil || csr.CheckSignature() != nil {
						http.Error(w, "CSR", 400)
						return
					}
					leaf := &x509.Certificate{SerialNumber: big.NewInt(99), DNSNames: csr.DNSNames, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
					parent := &x509.Certificate{PublicKey: issuer.key.Public(), Subject: pkix.Name{CommonName: "test issuer"}}
					der, err = x509.CreateCertificate(rand.Reader, leaf, parent, csr.PublicKey, issuer.key)
					if err != nil {
						t.Error(err)
						http.Error(w, "issuer", 400)
						return
					}
					certificate.Store(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
					w.Header().Set("Location", base+"/order")
					fmt.Fprintf(w, `{"status":"valid","certificate":"%s/certificate"}`, base)
				case "/certificate":
					w.Header().Set("Content-Type", "application/pem-certificate-chain")
					w.Write(certificate.Load().([]byte))
				default:
					http.NotFound(w, r)
				}
			})
			server := httptest.NewServer(handler)
			defer server.Close()
			issuer.directory = server.URL + "/directory"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cleaned := false
			issued, err := issuer.Issue(ctx, "site.example", func(_ context.Context, value string) error {
				if value != want {
					t.Fatal("incorrect DNS challenge")
				}
				resolver.set("_acme-challenge.site.example.", value)
				return nil
			}, func(context.Context) error { cleaned = true; return nil })
			if !cleaned || reject != (err != nil) {
				t.Fatalf("cleanup=%v err=%v", cleaned, err)
			}
			if !reject {
				if _, err = device.CheckServerCertificate(certificate.Load().([]byte), issued.PrivateKeyPEM, issued.Fingerprint[:], []string{"site.example"}, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
