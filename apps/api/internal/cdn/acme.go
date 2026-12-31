package cdn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"edge.local/platform/contracts/device"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/chacha20poly1305"
)

type issuedCertificate struct {
	ChainDER      [][]byte
	PrivateKeyPEM []byte
	Fingerprint   [32]byte
	NotBefore     time.Time
	NotAfter      time.Time
}

type acmeIssuer interface {
	Issue(context.Context, string, func(context.Context, string) error, func(context.Context) error) (issuedCertificate, error)
}

type acmeAuthority struct {
	key       *ecdsa.PrivateKey
	resolver  TXTResolver
	directory string
	transport http.RoundTripper
}

// ACME servers supply further endpoint URLs in the directory and order
// documents. Require TLS for each request, including those discovered URLs.
type acmeTransport struct{ next http.RoundTripper }

func (t acmeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil || req.URL.Fragment != "" {
		return nil, errors.New("invalid ACME endpoint")
	}
	resp, err := t.next.RoundTrip(req)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, 4<<20)
	}
	return resp, err
}

func newACMEIssuer(secret []byte) acmeIssuer {
	if len(secret) < 32 {
		return nil
	}
	directory := strings.TrimSpace(os.Getenv("EDGE_ACME_DIRECTORY"))
	if directory == "" {
		directory = acme.LetsEncryptURL
	}
	// All replicas use the same account and the ACME client's ES256 JWS implementation.
	for attempt := 0; attempt < 8; attempt++ {
		raw, err := hkdf.Key(sha256.New, secret, nil, "edge-cdn-acme-account-p256-v1/"+strconv.Itoa(attempt), 32)
		if err != nil {
			return nil
		}
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err == nil {
			return &acmeAuthority{key: key, directory: directory, resolver: net.DefaultResolver, transport: http.DefaultTransport}
		}
	}
	return nil
}

func (a *acmeAuthority) Issue(ctx context.Context, domain string, present func(context.Context, string) error, cleanup func(context.Context) error) (issuedCertificate, error) {
	client := &acme.Client{Key: a.key, DirectoryURL: a.directory, HTTPClient: &http.Client{
		Timeout: 30 * time.Second, Transport: acmeTransport{next: a.transport},
		// A returned 3xx is retriable in x/crypto/acme. Stop the request
		// outright so a redirect cannot monopolize an issuance slot.
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("ACME redirect denied") },
	}}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return issuedCertificate{}, err
	}
	order, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: domain}})
	if err != nil {
		return issuedCertificate{}, err
	}
	presented := false
	if cleanup != nil {
		defer func() {
			if !presented {
				return
			}
			cleanupCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer stop()
			_ = cleanup(cleanupCtx)
		}()
	}
	var pending []string
	for _, url := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return issuedCertificate{}, err
		}
		if authorization.Identifier.Type != "dns" || !strings.EqualFold(authorization.Identifier.Value, domain) || authorization.Wildcard {
			return issuedCertificate{}, ErrInvalid
		}
		if authorization.Status == acme.StatusValid {
			continue
		}
		var challenge *acme.Challenge
		for _, candidate := range authorization.Challenges {
			if candidate.Type == "dns-01" {
				challenge = candidate
				break
			}
		}
		if challenge == nil {
			return issuedCertificate{}, errors.New("ACME DNS-01 challenge unavailable")
		}
		value, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return issuedCertificate{}, err
		}
		presented = true
		if err = present(ctx, value); err != nil {
			return issuedCertificate{}, err
		}
		if err = a.waitForTXT(ctx, "_acme-challenge."+domain, value); err != nil {
			return issuedCertificate{}, err
		}
		pending = append(pending, url)
		if _, err = client.Accept(ctx, challenge); err != nil {
			return issuedCertificate{}, err
		}
	}
	for _, url := range pending {
		if _, err := client.WaitAuthorization(ctx, url); err != nil {
			return issuedCertificate{}, err
		}
	}
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		return issuedCertificate{}, err
	}
	if order.Status != acme.StatusReady || order.FinalizeURL == "" {
		return issuedCertificate{}, ErrConflict
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return issuedCertificate{}, err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
	}, privateKey)
	if err != nil {
		return issuedCertificate{}, err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, request, true)
	if err != nil || len(chain) == 0 {
		return issuedCertificate{}, errors.New("ACME certificate issuance failed")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return issuedCertificate{}, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return issuedCertificate{}, err
	}
	return issuedCertificate{ChainDER: chain, PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		Fingerprint: sha256.Sum256(chain[0]), NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

func (a *acmeAuthority) waitForTXT(ctx context.Context, name, value string) error {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		records, err := a.resolver.LookupTXT(ctx, name+".")
		if err == nil && slices.Contains(records, value) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type ACMEOrder struct {
	ID            string `json:"id"`
	ClaimID       string `json:"claim_id"`
	ConnectionID  string `json:"connection_id"`
	State         string `json:"state"`
	RetryAt       string `json:"retry_at,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
}

func (s *Service) CreateACMEOrder(ctx context.Context, actor, project, siteID, claimID, connectionID, key string) (ACMEOrder, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || !validID(claimID) || (connectionID != "" && !validID(connectionID)) || !validKey(key) {
		return ACMEOrder{}, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ACMEOrder{}, err
	}
	defer tx.Rollback()
	if _, err = authorizeProject(ctx, tx, actor, project, true); err != nil {
		return ACMEOrder{}, err
	}
	var domain string
	err = tx.QueryRowContext(ctx, `SELECT CAST(d.canonical_name AS CHAR) FROM domain_claims d
 JOIN cdn_sites s ON s.id=d.site_id WHERE d.id=UNHEX(?) AND d.site_id=UNHEX(?) AND s.project_id=UNHEX(?)
 AND d.verified_at IS NOT NULL AND d.released_at IS NULL FOR UPDATE`, claimID, siteID, project).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEOrder{}, ErrNotFound
	}
	if err != nil {
		return ACMEOrder{}, err
	}
	if connectionID == "" {
		connectionID, err = selectDNSConnectionTx(ctx, tx, project, domain)
		if err != nil {
			return ACMEOrder{}, err
		}
	}
	var zone string
	err = tx.QueryRowContext(ctx, `SELECT zone FROM dns_connections WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND state='valid'`,
		connectionID, project).Scan(&zone)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEOrder{}, ErrNotFound
	}
	if err != nil {
		return ACMEOrder{}, err
	}
	if !withinDNSZone(domain, zone) || len("_acme-challenge."+domain) > 253 {
		return ACMEOrder{}, ErrConflict
	}
	if err = singleACMEHost(ctx, tx, siteID); err != nil {
		return ACMEOrder{}, err
	}
	var existing ACMEOrder
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(claim_id)),LOWER(HEX(connection_id)),state,
 COALESCE(LOWER(HEX(certificate_id)),'') FROM acme_orders WHERE claim_id=UNHEX(?) AND request_key=?`, claimID, []byte(key)).
		Scan(&existing.ID, &existing.ClaimID, &existing.ConnectionID, &existing.State, &existing.CertificateID)
	if err == nil {
		if existing.ConnectionID != connectionID || existing.State == "failed" || existing.State == "expired" {
			return ACMEOrder{}, ErrConflict
		}
		_ = tx.Commit()
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ACMEOrder{}, err
	}
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(claim_id)),LOWER(HEX(connection_id)),state,
 COALESCE(LOWER(HEX(certificate_id)),'') FROM acme_orders WHERE claim_id=UNHEX(?)
 AND state IN ('pending','validating','retry') ORDER BY id LIMIT 1 FOR UPDATE`, claimID).
		Scan(&existing.ID, &existing.ClaimID, &existing.ConnectionID, &existing.State, &existing.CertificateID)
	if err == nil {
		if existing.ConnectionID != connectionID {
			return ACMEOrder{}, ErrConflict
		}
		_ = tx.Commit()
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ACMEOrder{}, err
	}
	id, err := newID()
	if err != nil {
		return ACMEOrder{}, err
	}
	requestKey := []byte(key)
	_, err = tx.ExecContext(ctx, `INSERT INTO acme_orders
 (id,claim_id,account_ref,connection_id,challenge_type,request_key,state,retry_at)
 VALUES(UNHEX(?),UNHEX(?),?,UNHEX(?),'dns-01',?,'pending',UTC_TIMESTAMP(6))`,
		id, claimID, []byte("p256-v1"), connectionID, requestKey)
	if err != nil {
		return ACMEOrder{}, err
	}
	if err = tx.Commit(); err != nil {
		return ACMEOrder{}, err
	}
	return ACMEOrder{ID: id, ClaimID: claimID, ConnectionID: connectionID, State: "pending"}, nil
}

func selectDNSConnectionTx(ctx context.Context, tx *sql.Tx, project, domain string) (string, error) {
	rows, err := tx.QueryContext(ctx, "SELECT LOWER(HEX(id)),zone FROM dns_connections WHERE project_id=UNHEX(?) AND state='valid' ORDER BY LENGTH(zone) DESC", project)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id, zone string
		if err := rows.Scan(&id, &zone); err != nil {
			return "", err
		}
		if withinDNSZone(domain, zone) {
			return id, nil
		}
	}
	return "", ruleError("dns_connection_required", "请先为域名所属区域连接托管 DNS", ErrConflict)
}

func (s *Service) RunACME(ctx context.Context, interval time.Duration) {
	if s.issuer == nil || interval < 5*time.Second {
		return
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		s.runCertificateJob(ctx, interval, func() error { return s.publishIssuedCertificates(ctx, 4) })
	})
	s.runCertificateJob(ctx, interval, func() error { _, err := s.issueACMEOrders(ctx, 4); return err })
	workers.Wait()
}

func (s *Service) runCertificateJob(ctx context.Context, interval time.Duration, job func() error) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if err := job(); err != nil && ctx.Err() == nil {
				log.Printf("CDN ACME processing deferred (%T)", err)
			}
			timer.Reset(interval)
		}
	}
}

// Explicit single-pass calls also process completed deliveries. Long-running
// replicas publish on an independent timer, even while a CA is unavailable.
func (s *Service) ProcessACMEOrders(ctx context.Context, limit int) (int, error) {
	processed, err := s.issueACMEOrders(ctx, limit)
	if err != nil {
		return processed, err
	}
	return processed, s.publishIssuedCertificates(ctx, limit)
}

func (s *Service) issueACMEOrders(ctx context.Context, limit int) (int, error) {
	if s.issuer == nil || limit < 1 || limit > 32 {
		return 0, ErrInvalid
	}
	if err := s.scheduleRenewals(ctx, limit); err != nil {
		return 0, err
	}
	var processed int
	var failures error
	for processed < limit {
		var workers sync.WaitGroup
		var results [4]error
		count := 0
		for count < len(results) && processed < limit {
			id, lease, err := s.claimACMEOrder(ctx)
			if err != nil || id == "" {
				failures = errors.Join(failures, err)
				break
			}
			i := count
			count++
			processed++
			workers.Go(func() {
				if issueErr := s.processACMEOrder(ctx, id, lease); issueErr != nil {
					next := "retry"
					if errors.Is(issueErr, sql.ErrNoRows) || errors.Is(issueErr, ErrInvalid) {
						next = "failed"
					}
					_, results[i] = s.db.ExecContext(ctx, `UPDATE acme_orders SET state=?,lease_id=NULL,retry_at=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE
 WHERE id=UNHEX(?) AND state='validating' AND lease_id=UNHEX(?) AND retry_at>UTC_TIMESTAMP(6)`, next, id, lease)
				}
			})
		}
		workers.Wait()
		failures = errors.Join(failures, errors.Join(results[:]...))
		if count < len(results) || failures != nil {
			break
		}
	}
	return processed, failures
}

// Claim a single order per transaction so each replica can take the
// next available order while its peers are waiting on external DNS or CA I/O.
func (s *Service) claimACMEOrder(ctx context.Context) (string, string, error) {
	tx, err := s.begin(ctx, true)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM acme_orders
 WHERE state IN ('pending','retry','validating') AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6))
 ORDER BY retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	lease, err := newID()
	if err != nil {
		return "", "", err
	}
	_, err = tx.ExecContext(ctx, `UPDATE acme_orders SET state='validating',lease_id=UNHEX(?),
 retry_at=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE id=UNHEX(?)`, lease, id)
	if err != nil {
		return "", "", err
	}
	return id, lease, tx.Commit()
}

func (s *Service) processACMEOrder(ctx context.Context, orderID, lease string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	var claimID, connectionID, domain, providerName, zone string
	var sealed, pending []byte
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(o.claim_id)),LOWER(HEX(o.connection_id)),CAST(d.canonical_name AS CHAR),
 c.provider,c.zone,c.credential_ref,o.challenge_value FROM acme_orders o JOIN domain_claims d ON d.id=o.claim_id
 JOIN cdn_sites s ON s.id=d.site_id JOIN dns_connections c ON c.id=o.connection_id AND c.project_id=s.project_id
 WHERE o.id=UNHEX(?) AND o.state='validating' AND o.lease_id=UNHEX(?) AND o.retry_at>UTC_TIMESTAMP(6) AND c.state='valid'
 AND d.verified_at IS NOT NULL AND d.released_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM domain_claims other WHERE other.site_id=d.site_id AND other.id<>d.id AND other.verified_at IS NOT NULL AND other.released_at IS NULL)`, orderID, lease).
		Scan(&claimID, &connectionID, &domain, &providerName, &zone, &sealed, &pending)
	if err != nil {
		return err
	}
	if !withinDNSZone(domain, zone) {
		return ErrInvalid
	}
	credentials, err := s.openDNS(mustBytes16(connectionID), sealed)
	if err != nil {
		return err
	}
	provider, err := s.providers(providerName, zone, credentials)
	if err != nil {
		return err
	}
	recordName := "_acme-challenge." + domain
	// Recover any record left by a dead owner before requesting a new
	// challenge. Only remove TXT values this order recorded as its own.
	cleanup := func(call context.Context) error {
		if len(pending) == 0 {
			return nil
		}
		if err := s.clearChallenge(call, mustBytes16(orderID), mustBytes16(lease)); err != nil {
			return err
		}
		pending = nil
		return nil
	}
	if err := cleanup(ctx); err != nil {
		return err
	}
	present := func(call context.Context, value string) error {
		if value == "" || len(value) > 128 {
			return ErrInvalid
		}
		if len(pending) > 0 {
			if string(pending) == value {
				return nil
			}
			return ErrConflict
		}
		records, err := provider.Lookup(call, recordName)
		if err != nil {
			return err
		}
		ttl := uint32(60)
		for _, record := range records {
			if strings.EqualFold(record.Name, recordName) && record.Type == "TXT" {
				if slices.Contains(record.Data, value) {
					return nil
				}
				ttl = record.TTL
			}
		}
		// Journal before making the remote write. A timeout is ambiguous:
		// the provider may have added the TXT record even without a reply.
		result, err := s.db.ExecContext(call, `UPDATE acme_orders SET challenge_value=?
 WHERE id=UNHEX(?) AND state='validating' AND lease_id=UNHEX(?) AND retry_at>UTC_TIMESTAMP(6)
 AND challenge_value IS NULL`, []byte(value), orderID, lease)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrConflict
		}
		pending = []byte(value)
		return provider.ChallengeTXT(call, recordName, value, ttl, true)
	}
	issued, err := s.issuer.Issue(ctx, domain, present, cleanup)
	if len(pending) > 0 {
		// Keep the marker if DNS is temporarily unavailable. Issuance and
		// certificate delivery can still complete without a second CA call.
		cleanupCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		_ = cleanup(cleanupCtx)
		stop()
	}
	if err != nil {
		return err
	}
	return s.storeIssuedCertificate(ctx, orderID, lease, claimID, domain, issued)
}

func (s *Service) storeIssuedCertificate(ctx context.Context, orderID, lease, claimID, domain string, issued issuedCertificate) error {
	if len(issued.ChainDER) == 0 || len(issued.PrivateKeyPEM) == 0 || len(issued.ChainDER) > 16 {
		return ErrInvalid
	}
	chainPEM := make([]byte, 0, 4096)
	for _, der := range issued.ChainDER {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	leaf, err := device.CheckServerCertificate(chainPEM, issued.PrivateKeyPEM, issued.Fingerprint[:], []string{domain}, time.Now())
	if err != nil {
		return ErrInvalid
	}
	issued.NotBefore, issued.NotAfter = leaf.NotBefore, leaf.NotAfter
	certificateID, err := newID()
	if err != nil {
		return err
	}
	chainSealed, err := sealMaterial(s.secret, "cdn-certificate-chain", mustBytes16(certificateID), chainPEM)
	if err != nil {
		return err
	}
	keySealed, err := sealMaterial(s.secret, "cdn-certificate-key", mustBytes16(certificateID), issued.PrivateKeyPEM)
	if err != nil {
		return err
	}
	fingerprint := hex.EncodeToString(issued.Fingerprint[:])
	tx, err := s.begin(ctx, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var site, project, zone string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(d.site_id)),LOWER(HEX(s.project_id)),c.zone FROM acme_orders o
 JOIN domain_claims d ON d.id=o.claim_id JOIN cdn_sites s ON s.id=d.site_id
 JOIN dns_connections c ON c.id=o.connection_id AND c.project_id=s.project_id
 WHERE o.id=UNHEX(?) AND o.lease_id=UNHEX(?) AND o.state='validating' AND o.retry_at>UTC_TIMESTAMP(6)
 AND d.id=UNHEX(?) AND d.canonical_name=? AND d.verified_at IS NOT NULL AND d.released_at IS NULL AND c.state='valid' FOR UPDATE`,
		orderID, lease, claimID, domain).Scan(&site, &project, &zone)
	if err != nil {
		return err
	}
	if !withinDNSZone(domain, zone) {
		return ErrInvalid
	}
	if err = singleACMEHost(ctx, tx, site); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO certificates
 (id,project_id,fingerprint,label,chain_ref,private_key_ref,not_before,not_after)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'ACME',?,?,?,?)`, certificateID, project, fingerprint,
		[]byte("certificate-material"), []byte("certificate-material"), issued.NotBefore, issued.NotAfter)
	if err != nil {
		if isDuplicate(err) {
			return ErrConflict
		}
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO certificate_materials(certificate_id,chain_ref,private_key_ref,created_at)
 VALUES(UNHEX(?),?,?,UTC_TIMESTAMP(6))`, certificateID, chainSealed, keySealed)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_placements p JOIN domain_claims d ON d.site_id=p.site_id
 SET p.certificate_sha256=UNHEX(?),p.revision=p.revision+1,p.updated_at=UTC_TIMESTAMP(6) WHERE d.id=UNHEX(?)`, fingerprint, claimID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE certificate_bindings SET retired_at=UTC_TIMESTAMP(6)
 WHERE claim_id=UNHEX(?) AND retired_at IS NULL`, claimID)
	if err != nil {
		return err
	}
	bindingID, err := newID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO certificate_bindings(id,claim_id,certificate_id,activated_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6))`, bindingID, claimID, certificateID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE acme_orders SET state='issued',certificate_id=UNHEX(?),lease_id=NULL,delivery_pending=TRUE,retry_at=NULL WHERE id=UNHEX(?)`, certificateID, orderID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func sealMaterial(secret []byte, domain string, aad, data []byte) ([]byte, error) {
	if len(secret) < 32 || len(aad) != 16 || len(data) > 1<<20 {
		return nil, ErrInvalid
	}
	hash := sha256.Sum256(append(append([]byte(domain+"\x00"), secret...), aad...))
	aead, err := chacha20poly1305.NewX(hash[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, len(nonce))
	copy(out, nonce)
	return aead.Seal(out, nonce, data, aad), nil
}

func openMaterial(secret []byte, domain string, aad, sealed []byte) ([]byte, error) {
	if len(secret) < 32 || len(aad) != 16 || len(sealed) < 24 {
		return nil, ErrInvalid
	}
	hash := sha256.Sum256(append(append([]byte(domain+"\x00"), secret...), aad...))
	aead, err := chacha20poly1305.NewX(hash[:])
	if err != nil {
		return nil, err
	}
	nonce := sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, sealed[aead.NonceSize():], aad)
}

func certificatePackageJSON(fingerprint string, chain, key []byte) ([]byte, error) {
	return json.Marshal(struct {
		Fingerprint string `json:"fingerprint"`
		ChainPEM    []byte `json:"chain_pem"`
		PrivatePEM  []byte `json:"private_key_pem"`
	}{Fingerprint: fingerprint, ChainPEM: chain, PrivatePEM: key})
}
