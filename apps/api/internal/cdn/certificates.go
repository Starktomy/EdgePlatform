package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
