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
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
	"golang.org/x/crypto/acme"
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
 VALUES(?,UNHEX(?),?,?, ?, ?,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, digest, machine, digest, der, digest[:16], make([]byte, 32))
	return private
}

func TestACMEDNS01IssuesStoresAndSealsCertificateMaterial(t *testing.T) {
	f := newFixture(t)
	secret := []byte("01234567890123456789012345678901")
	f.svc = NewWithSecret(f.db, f.resolver, secret)
	provider := &fakeDNSProvider{}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
	machine := f.machine("acme-machine", "online", `["cdn_https_v1"]`)
	machinePrivate := installTestMachineCertificate(t, f, machine)
	// Rotation can issue a newer credential before the live session reconnects.
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,RANDOM_BYTES(16),0,RANDOM_BYTES(16),cert_digest,UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE
 FROM machine_credentials WHERE machine_id=UNHEX(?)`, machine)
	installTestMachineCertificate(t, f, machine)
	f.exec(`UPDATE machine_credentials k JOIN machine_sessions s ON k.machine_id=s.machine_id
 SET k.expires_at=UTC_TIMESTAMP(6)+INTERVAL 2 HOUR WHERE k.machine_id=UNHEX(?) AND k.cert_digest<>s.cert_digest`, machine)
	oldCertificate := f.certificate("acme-old")
	site := f.verifiedSite("acme-site", "acme.example.test", origin(18092))
	f.place("acme-place", site.Site.ID, machine, oldCertificate.SHA256, "0")
	connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "acme-dns", DNSConnectionInput{
		Zone: "example.test", Provider: "rfc2136",
		Credentials: json.RawMessage(`{"server":"93.184.216.2:53","key_name":"edge","key_secret":"test","algorithm":"hmac-sha256"}`),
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
	replica := NewWithSecret(f.db, f.resolver, secret)
	replica.providers = f.svc.providers
	scheduled := make(chan error, 2)
	for _, api := range []*Service{f.svc, replica} {
		go func() { scheduled <- api.scheduleRenewals(f.ctx, 5) }()
	}
	for range 2 {
		if err = <-scheduled; err != nil {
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
				base := "https://" + r.Host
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
			server := httptest.NewTLSServer(handler)
			issuer.transport = server.Client().Transport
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

type acmeIssueFunc func(context.Context, string, func(context.Context, string) error, func(context.Context) error) (issuedCertificate, error)

func (fn acmeIssueFunc) Issue(ctx context.Context, domain string, present func(context.Context, string) error, cleanup func(context.Context) error) (issuedCertificate, error) {
	return fn(ctx, domain, present, cleanup)
}

const testOrderHost = "takeover.example.test"

func replicasWithACMEOrder(t *testing.T, provider dnsProvider) (*fixture, *Service, ACMEOrder) {
	t.Helper()
	f := newFixture(t)
	secret := []byte("01234567890123456789012345678901")
	peer := NewWithSecret(f.db, f.resolver, secret)
	f.svc = NewWithSecret(f.db, f.resolver, secret)
	for _, svc := range []*Service{f.svc, peer} {
		svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
		svc.issuer = &fakeACMEIssuer{certificate: testACMEIssuedCertificate(t, testOrderHost)}
	}
	site := f.verifiedSite("site", testOrderHost, origin(18092))
	connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "acme-dns", DNSConnectionInput{
		Zone: "example.test", Provider: "cloudflare", Credentials: json.RawMessage(`{"token":"test"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	order, err := f.svc.CreateACMEOrder(f.ctx, f.actor, f.project, site.Site.ID, site.Challenge.ClaimID, connection.ID, "open")
	if err != nil {
		t.Fatal(err)
	}
	return f, peer, order
}

func TestACMEReplicaFencesOldOwnerAndRecoversTXT(t *testing.T) {
	provider := &fakeDNSProvider{records: []storedDNSRecord{{Name: "_acme-challenge." + testOrderHost, Type: "TXT", TTL: 120, Data: []string{"unrelated", "acme-challenge-value"}}}}
	f, peer, order := replicasWithACMEOrder(t, provider)
	ready, resume := make(chan struct{}), make(chan struct{})
	oldCert := testACMEIssuedCertificate(t, testOrderHost)
	f.svc.issuer = acmeIssueFunc(func(ctx context.Context, _ string, present func(context.Context, string) error, _ func(context.Context) error) (issuedCertificate, error) {
		if err := present(ctx, "owner-challenge"); err != nil {
			return issuedCertificate{}, err
		}
		close(ready)
		select {
		case <-ctx.Done():
			return issuedCertificate{}, ctx.Err()
		case <-resume:
		}
		return oldCert, nil
	})
	done := make(chan error, 1)
	go func() { _, err := f.svc.ProcessACMEOrders(f.ctx, 1); done <- err }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("owner exited before challenge: %v", err)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='validating' AND challenge_value='owner-challenge'")
	if n, err := peer.ProcessACMEOrders(f.ctx, 1); n != 0 || err != nil {
		t.Fatalf("stole live lease: %d %v", n, err)
	}
	f.exec("UPDATE acme_orders SET retry_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	id, lease, err := peer.claimACMEOrder(f.ctx)
	if err != nil || id != order.ID {
		t.Fatalf("takeover: %s, %v", id, err)
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.count(0, "SELECT COUNT(*) FROM certificates")
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='validating' AND lease_id=UNHEX(?) AND challenge_value='owner-challenge'", lease)
	if provider.replaces != 1 {
		t.Fatal("stale owner could delete the current owner's record")
	}
	if err := peer.processACMEOrder(f.ctx, id, lease); err != nil {
		t.Fatal(err)
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='issued' AND lease_id IS NULL AND challenge_value IS NULL")
	f.count(1, "SELECT COUNT(*) FROM certificates")
	// The takeover removes the former owner's value and must not adopt an
	// identical challenge that was already present before the second order.
	if provider.replaces != 2 || len(provider.records) != 1 || !slices.Equal(provider.records[0].Data, []string{"unrelated", "acme-challenge-value"}) {
		t.Fatalf("TXT ownership lost: %+v", provider)
	}
}

type flakyChallengeDNS struct {
	fakeDNSProvider
	fail bool
}

func (d *flakyChallengeDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	if !add && d.fail {
		return ErrConflict
	}
	return d.fakeDNSProvider.ChallengeTXT(ctx, name, value, ttl, add)
}

func TestACMEReplicaRetriesCleanupWithoutReissuing(t *testing.T) {
	provider := &flakyChallengeDNS{fail: true}
	f, peer, _ := replicasWithACMEOrder(t, provider)
	issued := testACMEIssuedCertificate(t, testOrderHost)
	f.svc.issuer = acmeIssueFunc(func(ctx context.Context, _ string, present func(context.Context, string) error, _ func(context.Context) error) (issuedCertificate, error) {
		return issued, present(ctx, "temporary-value")
	})
	if n, err := f.svc.ProcessACMEOrders(f.ctx, 1); n != 1 || err == nil {
		t.Fatalf("issue during DNS outage: %d %v", n, err)
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='issued' AND challenge_value='temporary-value' AND delivery_pending=FALSE AND retry_at>UTC_TIMESTAMP(6)")
	f.exec("UPDATE acme_orders SET retry_at=NULL")
	provider.fail = false
	if n, err := peer.ProcessACMEOrders(f.ctx, 1); n != 0 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
	if peer.issuer.(*fakeACMEIssuer).clientCount != 0 || provider.replaces != 2 {
		t.Fatal("cleanup must not reissue a certificate")
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='issued' AND challenge_value IS NULL AND retry_at IS NULL")
	f.count(1, "SELECT COUNT(*) FROM certificates")
}

func TestACMESnapshotRenewalDuringCertificateHandoff(t *testing.T) {
	f, peer, order := replicasWithACMEOrder(t, &fakeDNSProvider{})
	var site string
	if err := f.db.QueryRowContext(f.ctx, "SELECT LOWER(HEX(site_id)) FROM domain_claims WHERE id=UNHEX(?)", order.ClaimID).Scan(&site); err != nil {
		t.Fatal(err)
	}
	machine := f.onlineMachine("renewal")
	f.place("place", site, machine, f.certificate("initial").SHA256, "0")
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, machine, "initial", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300, AutoRenew: true}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.ProcessACMEOrders(f.ctx, 1); n != 1 || err != nil {
		t.Fatalf("initial: %d %v", n, err)
	}
	f.exec("UPDATE assignments SET active_rev=desired_rev,state='active'")
	f.exec("UPDATE cdn_releases SET verified=1,renew_at=UTC_TIMESTAMP(6) WHERE revision=2")
	f.exec("UPDATE certificates SET not_before=UTC_TIMESTAMP(6)-INTERVAL 4 HOUR WHERE project_id IS NOT NULL")
	if err := peer.scheduleRenewals(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	id, lease, err := peer.claimACMEOrder(f.ctx)
	if err != nil || id == "" {
		t.Fatalf("no renewal: %v", err)
	}
	if err := peer.processACMEOrder(f.ctx, id, lease); err != nil {
		t.Fatal(err)
	}
	// Issuance retired the old binding in one transaction. Let the other
	// replica renew the active lease before the delivery worker resumes.
	if err := f.svc.renewDueLeases(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	if err := peer.publishIssuedCertificates(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(3, "SELECT COUNT(*) FROM cdn_releases")
	f.count(0, "SELECT COUNT(*) FROM acme_orders WHERE delivery_pending=TRUE")
	next := f.manifest(machine, 3)
	want := peer.issuer.(*fakeACMEIssuer).certificate.Fingerprint
	if len(next.Sites) != 1 || !bytes.Equal(next.Sites[0].CertificateSha256, want[:]) || len(next.Sites[0].SealedCertificateRef) == 0 {
		t.Fatal("lease renewal dropped the site during certificate handoff")
	}
}

func TestACMERequiresTLSAndRejectsRedirects(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/untrusted", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	issuer := newACMEIssuer(make([]byte, 32)).(*acmeAuthority)
	issuer.directory = server.URL + "/directory"
	issuer.transport = server.Client().Transport
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := issuer.Issue(ctx, "test.example", nil, nil); err == nil || calls.Load() != 1 {
		t.Fatalf("ACME redirect handling: %v, requests=%d", err, calls.Load())
	}
	for _, url := range []string{"http://ca.example/order", "https://user@ca.example/auth", "https://ca.example/new#other"} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = (acmeTransport{}).RoundTrip(req); err == nil {
			t.Errorf("allowed %s", url)
		}
	}
}

func TestACMEWaitsForLiveSessionWithoutBlockingOtherReplicas(t *testing.T) {
	f, peer, order := replicasWithACMEOrder(t, &fakeDNSProvider{})
	var site string
	if err := f.db.QueryRowContext(f.ctx, "SELECT LOWER(HEX(site_id)) FROM domain_claims WHERE id=UNHEX(?)", order.ClaimID).Scan(&site); err != nil {
		t.Fatal(err)
	}
	first, second := f.onlineMachine("first"), f.onlineMachine("second")
	f.exec("UPDATE machines SET fault_domain='second' WHERE id=UNHEX(?)", second)
	cert := f.certificate("initial")
	f.place("place", site, first, cert.SHA256, "0")
	if _, err := f.svc.PublishRelease(f.ctx, f.staff, first, "initial", ReleaseInput{Listen: "127.0.0.1:443", ExpiresInSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Replicate(f.ctx, f.staff, site, "second-replica", ReplicaInput{
		MachineID: second, CertificateSHA256: cert.SHA256, Listen: "127.0.0.1:444",
		PublicCacheTTLSeconds: 120, DeniedPaths: []string{"/private"}, ExpiresInSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	// The disconnected machine has two unrevoked credentials. Neither may
	// receive private material until its actual session is known.
	installTestMachineCertificate(t, f, second)
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)", second)
	if n, err := f.svc.ProcessACMEOrders(f.ctx, 1); n != 1 || err == nil {
		t.Fatalf("issue with an expired session: %d %v", n, err)
	}
	f.count(1, "SELECT COUNT(*) FROM acme_orders WHERE state='issued' AND delivery_pending=TRUE")
	f.count(1, "SELECT COUNT(*) FROM cdn_releases WHERE revision=2")
	if len(f.manifest(first, 2).Sites[0].SealedCertificateRef) == 0 {
		t.Fatal("online replica was skipped")
	}
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE,epoch=2 WHERE machine_id=UNHEX(?)", second)
	f.exec("UPDATE acme_orders SET retry_at=NULL")
	if err := peer.publishIssuedCertificates(f.ctx, 1); err == nil {
		t.Fatal("accepted a stale session epoch")
	}
	f.exec("UPDATE machines SET session_epoch=2 WHERE id=UNHEX(?)", second)
	f.exec("UPDATE acme_orders SET retry_at=NULL")
	if err := peer.publishIssuedCertificates(f.ctx, 1); err != nil {
		t.Fatal(err)
	}
	f.count(0, "SELECT COUNT(*) FROM acme_orders WHERE delivery_pending=TRUE")
	f.count(4, "SELECT COUNT(*) FROM cdn_releases")
	if len(f.manifest(second, 2).Sites[0].SealedCertificateRef) == 0 {
		t.Fatal("reconnected replica was skipped")
	}
}
