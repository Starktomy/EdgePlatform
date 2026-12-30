package cdn

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/contracts/device"
	"github.com/go-sql-driver/mysql"
)

// Certificate is public metadata for a certificate whose chain and private key
// are pre-provisioned in a node's private directory. Secret references never
// cross the HTTP boundary.
type Certificate struct {
	ID        string   `json:"id"`
	SHA256    string   `json:"sha256"`
	Label     string   `json:"label,omitempty"`
	Hosts     []string `json:"hosts"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	ExpiresAt string   `json:"expires_at"`
	Material  bool     `json:"material_available,omitempty"`
}

type CertificateInput struct {
	SHA256    string
	Label     string
	NotBefore time.Time
	NotAfter  time.Time
}

func normalizeCertificateLabel(value string) (string, error) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > 256 || !utf8.ValidString(value) {
		return "", ErrInvalid
	}
	for _, rune := range value {
		if unicode.IsControl(rune) {
			return "", ErrInvalid
		}
	}
	return value, nil
}

func loadCertificateTx(ctx context.Context, tx *sql.Tx, id string) (Certificate, error) {
	if !validID(id) {
		return Certificate{}, ErrInvalid
	}
	var certificate Certificate
	var fingerprint string
	var notBefore, notAfter string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(fingerprint)),label,
 DATE_FORMAT(not_before,'%Y-%m-%dT%H:%i:%s.%fZ'),
 DATE_FORMAT(not_after,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM certificates WHERE id=UNHEX(?) AND project_id IS NULL`, id).
		Scan(&certificate.ID, &fingerprint, &certificate.Label, &notBefore, &notAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, ErrNotFound
	}
	if err != nil {
		return Certificate{}, err
	}
	certificate.SHA256 = fingerprint
	certificate.NotBefore, certificate.NotAfter, certificate.ExpiresAt = notBefore, notAfter, notAfter
	certificate.Hosts = []string{}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT CONVERT(d.canonical_name USING utf8mb4)
 FROM cdn_placements p
 JOIN domain_claims d ON d.site_id=p.site_id AND d.verified_at IS NOT NULL AND d.released_at IS NULL
 WHERE p.certificate_sha256=UNHEX(?) ORDER BY d.canonical_name`, fingerprint)
	if err != nil {
		return Certificate{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return Certificate{}, err
		}
		certificate.Hosts = append(certificate.Hosts, host)
	}
	return certificate, rows.Err()
}

func (s *Service) AdminCertificatesPage(ctx context.Context, actor, after string, limit int) ([]Certificate, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM certificates
 WHERE project_id IS NULL AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, limit+1)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	certificates := make([]Certificate, 0, len(ids))
	for _, id := range ids {
		certificate, err := loadCertificateTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}

// CreateCertificate registers only an opaque node-local reference and public
// certificate validity. The certificate chain and private key remain outside
// the control plane. The Rust worker verifies their actual bytes at deploy.
func (s *Service) CreateCertificate(ctx context.Context, actor, key string, input CertificateInput) (Certificate, error) {
	if !validID(actor) || !validKey(key) || input.SHA256 == "" {
		return Certificate{}, ErrInvalid
	}
	fingerprint, err := hex.DecodeString(input.SHA256)
	if err != nil || len(fingerprint) != sha256.Size || strings.ToLower(input.SHA256) != input.SHA256 || !validKey(input.SHA256) {
		return Certificate{}, ErrInvalid
	}
	label, err := normalizeCertificateLabel(input.Label)
	if err != nil || input.NotBefore.IsZero() || input.NotAfter.IsZero() || !input.NotAfter.After(input.NotBefore) ||
		!input.NotAfter.After(time.Now().UTC()) {
		return Certificate{}, ErrInvalid
	}
	notBefore, notAfter := input.NotBefore.UTC().Truncate(time.Microsecond), input.NotAfter.UTC().Truncate(time.Microsecond)
	digest := sha256.Sum256([]byte("cdn.certificate.create|" + input.SHA256 + "|" + label + "|" +
		notBefore.Format(time.RFC3339Nano) + "|" + notAfter.Format(time.RFC3339Nano)))

	tx, err := s.begin(ctx, true)
	if err != nil {
		return Certificate{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return Certificate{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return Certificate{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, platformScopeID, "cdn.certificate.create", key, digest, true); err != nil {
		return Certificate{}, err
	} else if found {
		if len(result) != 16 {
			return Certificate{}, ErrConflict
		}
		return loadCertificateTx(ctx, tx, hex.EncodeToString(result))
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM certificates WHERE fingerprint=?`, fingerprint).Scan(&exists)
	if err == nil {
		return Certificate{}, ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, err
	}
	id, err := newID()
	if err != nil {
		return Certificate{}, err
	}
	localRef := []byte("node-local:" + input.SHA256)
	_, err = tx.ExecContext(ctx, `INSERT INTO certificates
 (id,project_id,fingerprint,label,chain_ref,private_key_ref,not_before,not_after)
 VALUES(UNHEX(?),NULL,?,?,?,?,?,?)`, id, fingerprint, label, localRef, localRef, notBefore, notAfter)
	if err != nil {
		var duplicate *mysql.MySQLError
		if errors.As(err, &duplicate) && duplicate.Number == 1062 {
			return Certificate{}, ErrConflict
		}
		return Certificate{}, err
	}
	raw, _ := hex.DecodeString(id)
	if err := saveIdempotency(ctx, tx, actor, platformScopeID, "cdn.certificate.create", key, digest, raw); err != nil {
		return Certificate{}, err
	}
	if err := recordAudit(ctx, tx, platformScopeID, actor, "cdn.certificate.create", id, digest[:]); err != nil {
		return Certificate{}, err
	}
	certificate, err := loadCertificateTx(ctx, tx, id)
	if err != nil {
		return Certificate{}, err
	}
	if err := tx.Commit(); err != nil {
		return Certificate{}, err
	}
	return certificate, nil
}

func (s *Service) sealedCertificateForMachineTx(ctx context.Context, tx *sql.Tx, machineID, siteID, fingerprint string, hosts []string) ([]byte, error) {
	valid, err := eligibleCertificateTx(ctx, tx, siteID, fingerprint)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, ErrConflict
	}
	var certificateID, chainSealed, keySealed []byte
	err = tx.QueryRowContext(ctx, `SELECT m.certificate_id,m.chain_ref,m.private_key_ref
 FROM certificate_materials m JOIN certificates c ON c.id=m.certificate_id WHERE c.fingerprint=UNHEX(?)`, fingerprint).
		Scan(&certificateID, &chainSealed, &keySealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	chain, err := openMaterial(s.secret, "cdn-certificate-chain", certificateID, chainSealed)
	if err != nil {
		return nil, ErrInvalid
	}
	privateKey, err := openMaterial(s.secret, "cdn-certificate-key", certificateID, keySealed)
	if err != nil {
		return nil, ErrInvalid
	}
	digest, err := hex.DecodeString(fingerprint)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err = device.CheckServerCertificate(chain, privateKey, digest, hosts, time.Now()); err != nil {
		return nil, ruleError("certificate_host_mismatch", "证书与站点域名或密钥不匹配", ErrConflict)
	}
	packageRaw, err := certificatePackageJSON(fingerprint, chain, privateKey)
	if err != nil || len(packageRaw) > 256<<10 {
		return nil, ErrInvalid
	}
	var leafDER []byte
	err = tx.QueryRowContext(ctx, `SELECT k.leaf_der FROM machine_credentials k JOIN machines m
 ON m.id=k.machine_id AND k.auth_epoch=m.auth_epoch
 LEFT JOIN machine_sessions ms ON ms.machine_id=k.machine_id AND ms.cert_digest=k.cert_digest AND ms.epoch=m.session_epoch AND m.lifecycle='online' AND ms.lease_until>UTC_TIMESTAMP(6)
 WHERE k.machine_id=UNHEX(?) AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 ORDER BY (ms.cert_digest IS NOT NULL) DESC, k.expires_at DESC,k.cert_digest DESC LIMIT 1`, machineID).Scan(&leafDER)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ruleError("machine_key_unavailable", "节点没有可用的机器证书，不能封装 CDN 证书材料", ErrConflict)
	}
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, ErrInvalid
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalid
	}
	return device.SealProxy(packageRaw, publicKey, mustBytes16(machineID))
}

func (s *Service) SiteCertificates(ctx context.Context, actor, project, siteID string) ([]Certificate, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = authorizeProject(ctx, tx, actor, project, false); err != nil {
		return nil, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(c.id)),LOWER(HEX(c.fingerprint)),c.label,
 DATE_FORMAT(c.not_before,'%Y-%m-%dT%H:%i:%s.%fZ'),
 DATE_FORMAT(c.not_after,'%Y-%m-%dT%H:%i:%s.%fZ'),m.certificate_id IS NOT NULL
 FROM certificates c LEFT JOIN certificate_materials m ON m.certificate_id=c.id
 WHERE EXISTS(SELECT 1 FROM certificate_bindings b JOIN domain_claims d ON d.id=b.claim_id
   WHERE b.certificate_id=c.id AND b.retired_at IS NULL AND d.site_id=UNHEX(?) AND d.released_at IS NULL)
 OR EXISTS(SELECT 1 FROM cdn_placements p WHERE p.site_id=UNHEX(?) AND p.certificate_sha256=c.fingerprint)
 ORDER BY (m.certificate_id IS NOT NULL) DESC,c.not_after DESC,c.id`, siteID, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Certificate
	for rows.Next() {
		var item Certificate
		if err := rows.Scan(&item.ID, &item.SHA256, &item.Label, &item.NotBefore, &item.NotAfter, &item.Material); err != nil {
			return nil, err
		}
		item.ExpiresAt = item.NotAfter
		item.Hosts = []string{}
		out = append(out, item)
	}
	return out, rows.Err()
}

// Node-local certificates are registered by an operator. Managed private
// material may be sealed only for the active binding of the owning site.
func eligibleCertificateTx(ctx context.Context, tx *sql.Tx, siteID, fingerprint string) (bool, error) {
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT c.not_before<=UTC_TIMESTAMP(6) AND c.not_after>UTC_TIMESTAMP(6)
 FROM certificates c WHERE c.fingerprint=UNHEX(?) AND (
 (c.project_id IS NULL AND NOT EXISTS(SELECT 1 FROM certificate_materials m WHERE m.certificate_id=c.id))
 OR EXISTS(SELECT 1 FROM certificate_bindings b JOIN domain_claims d ON d.id=b.claim_id
 JOIN cdn_sites s ON s.id=d.site_id AND s.project_id=c.project_id
 WHERE b.certificate_id=c.id AND b.retired_at IS NULL AND d.site_id=UNHEX(?) AND d.verified_at IS NOT NULL AND d.released_at IS NULL))
 FOR UPDATE`, fingerprint, siteID).Scan(&valid)
	return valid, err
}
