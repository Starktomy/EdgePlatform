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
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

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
	key       ed25519.PrivateKey
	directory string
}

func newACMEIssuer(secret []byte) acmeIssuer {
	if len(secret) < 32 {
		return nil
	}
	directory := strings.TrimSpace(os.Getenv("EDGE_ACME_DIRECTORY"))
	if directory == "" {
		directory = acme.LetsEncryptURL
	}
	seed := sha256.Sum256(append([]byte("edge-cdn-acme-account-v1\x00"), secret...))
	return &acmeAuthority{key: ed25519.NewKeyFromSeed(seed[:]), directory: directory}
}

func (a *acmeAuthority) Issue(ctx context.Context, domain string, present func(context.Context, string) error, cleanup func(context.Context) error) (issuedCertificate, error) {
	client := &acme.Client{Key: a.key, DirectoryURL: a.directory, HTTPClient: &http.Client{Timeout: 30 * time.Second}}
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return issuedCertificate{}, err
	}
	order, err := client.AuthorizeOrder(ctx, []acme.AuthzID{{Type: "dns", Value: domain}})
	if err != nil {
		return issuedCertificate{}, err
	}
	var pending []string
	for _, url := range order.AuthzURLs {
		authorization, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return issuedCertificate{}, err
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
		if err = present(ctx, value); err != nil {
			return issuedCertificate{}, err
		}
		pending = append(pending, url)
		if _, err = client.Accept(ctx, challenge); err != nil {
			return issuedCertificate{}, err
		}
	}
	if cleanup != nil {
		defer func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = cleanup(cleanupCtx)
		}()
	}
	for _, url := range pending {
		if _, err := client.WaitAuthorization(ctx, url); err != nil {
			return issuedCertificate{}, err
		}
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

type ACMEOrder struct {
	ID            string `json:"id"`
	ClaimID       string `json:"claim_id"`
	ConnectionID  string `json:"connection_id"`
	State         string `json:"state"`
	RetryAt       string `json:"retry_at,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
}

func (s *Service) CreateACMEOrder(ctx context.Context, actor, project, siteID, claimID, connectionID, key string) (ACMEOrder, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || !validID(claimID) || !validKey(key) {
		return ACMEOrder{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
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
 AND d.verified_at IS NOT NULL AND d.released_at IS NULL`, claimID, siteID, project).Scan(&domain)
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
	var connectionExists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM dns_connections WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND state='valid'`,
		connectionID, project).Scan(&connectionExists)
	if errors.Is(err, sql.ErrNoRows) {
		return ACMEOrder{}, ErrNotFound
	}
	if err != nil {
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
		id, claimID, []byte("service-key-v1"), connectionID, requestKey)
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
		if domain == zone || strings.HasSuffix(domain, "."+zone) {
			return id, nil
		}
	}
	return "", ruleError("dns_connection_required", "请先为域名所属区域连接托管 DNS", ErrConflict)
}

func (s *Service) RunACME(ctx context.Context, interval time.Duration) {
	if s.issuer == nil || interval < 5*time.Second {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			_, _ = s.ProcessACMEOrders(ctx, 4)
			timer.Reset(interval)
		}
	}
}

func (s *Service) ProcessACMEOrders(ctx context.Context, limit int) (int, error) {
	if s.issuer == nil || limit < 1 || limit > 32 {
		return 0, ErrInvalid
	}
	var ids []string
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM acme_orders
 WHERE state IN ('pending','retry') AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6)) ORDER BY retry_at,id LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	processed := 0
	for _, id := range ids {
		result, err := s.db.ExecContext(ctx, `UPDATE acme_orders SET state='validating',retry_at=NULL
 WHERE id=UNHEX(?) AND state IN ('pending','retry') AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6))`, id)
		if err != nil {
			return processed, err
		}
		affected, _ := result.RowsAffected()
		if affected != 1 {
			continue
		}
		processed++
		if err := s.processACMEOrder(ctx, id); err != nil {
			_, _ = s.db.ExecContext(context.Background(), `UPDATE acme_orders SET state='retry',retry_at=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE WHERE id=UNHEX(?)`, id)
		}
	}
	return processed, nil
}

func (s *Service) processACMEOrder(ctx context.Context, orderID string) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	var claimID, connectionID, domain, providerName, zone string
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(o.claim_id)),LOWER(HEX(o.connection_id)),CAST(d.canonical_name AS CHAR),
 c.provider,c.zone,c.credential_ref FROM acme_orders o JOIN domain_claims d ON d.id=o.claim_id
 JOIN dns_connections c ON c.id=o.connection_id WHERE o.id=UNHEX(?)`, orderID).
		Scan(&claimID, &connectionID, &domain, &providerName, &zone, &sealed)
	if err != nil {
		return err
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
	var mu sync.Mutex
	var original []string
	present := func(call context.Context, value string) error {
		mu.Lock()
		defer mu.Unlock()
		records, err := provider.Lookup(call, recordName)
		if err != nil {
			return err
		}
		original = original[:0]
		for _, record := range records {
			if strings.EqualFold(record.Type, "TXT") && strings.EqualFold(record.Name, recordName) {
				original = append(original, record.Data...)
			}
		}
		values := append(append([]string(nil), original...), value)
		return provider.Replace(call, recordName, "TXT", values, 60)
	}
	cleanup := func(call context.Context) error {
		mu.Lock()
		values := append([]string(nil), original...)
		mu.Unlock()
		return provider.Replace(call, recordName, "TXT", values, 60)
	}
	issued, err := s.issuer.Issue(ctx, domain, present, cleanup)
	if err != nil {
		return err
	}
	return s.storeIssuedCertificate(ctx, orderID, claimID, issued)
}

func (s *Service) storeIssuedCertificate(ctx context.Context, orderID, claimID string, issued issuedCertificate) error {
	if len(issued.ChainDER) == 0 || len(issued.PrivateKeyPEM) == 0 || len(issued.ChainDER) > 16 {
		return ErrInvalid
	}
	chainPEM := make([]byte, 0, 4096)
	for _, der := range issued.ChainDER {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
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
	_, err = tx.ExecContext(ctx, `INSERT INTO certificates
 (id,project_id,fingerprint,label,chain_ref,private_key_ref,not_before,not_after)
 VALUES(UNHEX(?),NULL,UNHEX(?),'ACME',?,?,?,?)`, certificateID, fingerprint,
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
 SET p.certificate_sha256=UNHEX(?),p.updated_at=UTC_TIMESTAMP(6) WHERE d.id=UNHEX(?)`, fingerprint, claimID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE certificate_bindings SET retired_at=UTC_TIMESTAMP(6)
 WHERE claim_id=UNHEX(?) AND retired_at IS NULL`, claimID)
	if err != nil {
		return err
	}
	bindingID, _ := newID()
	_, err = tx.ExecContext(ctx, `INSERT INTO certificate_bindings(id,claim_id,certificate_id,activated_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UTC_TIMESTAMP(6))`, bindingID, claimID, certificateID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE acme_orders SET state='issued',certificate_id=UNHEX(?),retry_at=NULL WHERE id=UNHEX(?)`, certificateID, orderID)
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
