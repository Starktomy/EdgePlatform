// Package cdn owns tenant-scoped CDN site configuration. It records immutable
// site revisions, pending DNS proof and validated origins. Edge delivery and
// certificate issuance remain separate operations.
package cdn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

var (
	ErrInvalid      = errors.New("invalid CDN request")
	ErrDenied       = errors.New("CDN action denied")
	ErrConflict     = errors.New("CDN configuration conflict")
	ErrNotFound     = errors.New("CDN resource not found")
	ErrPrecondition = errors.New("CDN revision does not match")
)

// RuleError gives an operator an actionable reason for a rejected deployment
// while preserving the sentinel semantics used by the HTTP classifier.
type RuleError struct {
	Code   string
	Detail string
	Cause  error
}

func (e *RuleError) Error() string { return e.Detail }
func (e *RuleError) Unwrap() error { return e.Cause }

func ruleError(code, detail string, cause error) error {
	return &RuleError{Code: code, Detail: detail, Cause: cause}
}

// TXTResolver is deliberately injected so verification can be tested without
// external DNS. The production service uses net.DefaultResolver.
type TXTResolver interface {
	LookupTXT(context.Context, string) ([]string, error)
}

type Service struct {
	db        *sql.DB
	resolver  TXTResolver
	secret    []byte
	providers func(string, string, dnsCredentials) (dnsProvider, error)
	issuer    acmeIssuer
}

func New(db *sql.DB, resolver TXTResolver) *Service {
	return NewWithSecret(db, resolver, nil)
}

// NewWithSecret enables encrypted managed-DNS credentials and ACME material.
// The key must be shared by all API replicas; domain separation is internal.
func NewWithSecret(db *sql.DB, resolver TXTResolver, secret []byte) *Service {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Service{db: db, resolver: resolver, secret: bytes.Clone(secret), providers: makeDNSProvider, issuer: newACMEIssuer(secret)}
}

type requestIDKey struct{}

// WithRequestID ties audit entries to the canonical HTTP request ID.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

func auditRequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	if validID(id) {
		return id
	}
	id, err := newID()
	if err != nil {
		return "00000000000000000000000000000000"
	}
	return id
}

type Site struct {
	ID            string   `json:"id"`
	ProjectID     string   `json:"project_id,omitempty"`
	EntitlementID string   `json:"entitlement_id,omitempty"`
	Label         string   `json:"label,omitempty"`
	Domain        string   `json:"domain"`
	Domains       []Domain `json:"domains,omitempty"`
	Origins       []Origin `json:"origins,omitempty"`
	Enabled       bool     `json:"enabled"`
	Revision      string   `json:"revision"`
	State         string   `json:"state"`
}

type Domain struct {
	ID         string `json:"id"`
	Domain     string `json:"domain"`
	Verified   bool   `json:"verified"`
	ExpiresAt  string `json:"expires_at"`
	VerifiedAt string `json:"verified_at,omitempty"`
}

type OriginInput struct {
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	HostHeader string `json:"host_header,omitempty"`
	Port       uint32 `json:"port"`
	Weight     uint32 `json:"weight"`
	TLSName    string `json:"tls_name"`
}

type Origin struct {
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	HostHeader string `json:"host_header,omitempty"`
	Port       uint32 `json:"port"`
	Weight     uint32 `json:"weight"`
	TLSName    string `json:"tls_name,omitempty"`
}

type DomainChallenge struct {
	ClaimID    string `json:"claim_id"`
	Domain     string `json:"domain"`
	RecordName string `json:"record_name"`
	RecordType string `json:"record_type"`
	Value      string `json:"value,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	Replayed   bool   `json:"replayed,omitempty"`
}

type SiteCreated struct {
	Site      Site             `json:"site"`
	Challenge *DomainChallenge `json:"challenge,omitempty"`
}

type DomainVerification struct {
	ClaimID   string `json:"claim_id"`
	Domain    string `json:"domain"`
	Verified  bool   `json:"verified"`
	State     string `json:"state"`
	CheckedAt string `json:"checked_at"`
}

type Version struct {
	Revision string `json:"revision"`
	State    string `json:"state"`
	Digest   string `json:"digest"`
}

type Pool struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Region string `json:"region"`
}

type Change struct {
	SiteID   string
	Revision uint64
}

type CreateSiteInput struct {
	EntitlementID string
	Domain        string
	Origins       []OriginInput
}

type access struct {
	orgID        string
	role         string
	projectRole  bool
	projectAdmin bool
}

func (a access) canRead() bool {
	return a.role == "owner" || a.role == "admin" || a.projectRole
}

func (a access) canWrite() bool {
	return a.role == "owner" || a.role == "admin" || a.projectAdmin
}

func newID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func validID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validKey(value string) bool {
	return len(value) > 0 && len(value) <= 96 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, " \t\r\n")
}

func (s *Service) begin(ctx context.Context, write bool) (*sql.Tx, error) {
	var options *sql.TxOptions
	if write {
		options = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return s.db.BeginTx(ctx, options)
}

func authorizeProject(ctx context.Context, tx *sql.Tx, actor, project string, write bool) (access, error) {
	if !validID(actor) || !validID(project) {
		return access{}, ErrInvalid
	}
	query := `SELECT LOWER(HEX(p.org_id)),m.role_key,
 EXISTS(SELECT 1 FROM project_roles r WHERE r.org_id=p.org_id AND r.project_id=p.id AND r.user_id=m.user_id),
 EXISTS(SELECT 1 FROM project_roles r WHERE r.org_id=p.org_id AND r.project_id=p.id AND r.user_id=m.user_id AND r.role_key IN ('owner','admin','developer'))
 FROM projects p
 JOIN memberships m ON m.org_id=p.org_id AND m.audience='customer' AND m.user_id=UNHEX(?)
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience AND i.state='active'
 WHERE p.id=UNHEX(?)`
	if write {
		query += " FOR UPDATE"
	}
	var a access
	err := tx.QueryRowContext(ctx, query, actor, project).Scan(&a.orgID, &a.role, &a.projectRole, &a.projectAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		return access{}, ErrNotFound
	}
	if err != nil {
		return access{}, err
	}
	if write && !a.canWrite() {
		return access{}, ErrDenied
	}
	if !write && !a.canRead() {
		return access{}, ErrDenied
	}
	return a, nil
}

func authorizeStaff(ctx context.Context, tx *sql.Tx, actor string, lock bool) error {
	if !validID(actor) {
		return ErrInvalid
	}
	query := `SELECT 1 FROM staff_roles r
 JOIN identities i ON i.id=r.identity_id AND i.audience='staff' AND i.state='active'
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='cdn'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))`
	if lock {
		query += " FOR UPDATE"
	}
	var exists int
	err := tx.QueryRowContext(ctx, query, actor).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func lockActor(ctx context.Context, tx *sql.Tx, actor string) error {
	var id []byte
	err := tx.QueryRowContext(ctx, `SELECT id FROM identities WHERE id=UNHEX(?) AND state='active' FOR UPDATE`, actor).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func idempotency(ctx context.Context, tx *sql.Tx, actor, scope, action, key string, digest [32]byte, lock bool) (bool, []byte, error) {
	if !validID(actor) || !validID(scope) || action == "" || !validKey(key) {
		return false, nil, ErrInvalid
	}
	query := `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=?`
	if lock {
		query += " FOR UPDATE"
	}
	var prior, result []byte
	err := tx.QueryRowContext(ctx, query, actor, scope, action, key).Scan(&prior, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !bytes.Equal(prior, digest[:]) {
		return false, nil, ErrConflict
	}
	return true, result, nil
}

func saveIdempotency(ctx context.Context, tx *sql.Tx, actor, scope, action, key string, digest [32]byte, result []byte) error {
	if len(result) > 512 {
		return ErrInvalid
	}
	rowID, err := newID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		rowID, actor, scope, action, []byte(key), digest[:], result)
	return err
}

func recordAudit(ctx context.Context, tx *sql.Tx, org, actor, action, resource string, digest []byte) error {
	if !validID(resource) {
		return ErrInvalid
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		auditRequestID(ctx), org, actor, action, resource, auditRequestID(ctx), digest)
	return err
}

func encodeSiteRevision(site string, revision uint64) ([]byte, error) {
	if !validID(site) {
		return nil, ErrInvalid
	}
	raw, err := hex.DecodeString(site)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 24)
	copy(out[:16], raw)
	binary.BigEndian.PutUint64(out[16:], revision)
	return out, nil
}

func decodeSiteRevision(raw []byte) (string, uint64, error) {
	if len(raw) != 24 {
		return "", 0, ErrInvalid
	}
	return hex.EncodeToString(raw[:16]), binary.BigEndian.Uint64(raw[16:]), nil
}

func normalizeHostname(value string, requireDot bool) (string, error) {
	if value == "" || len(value) > 256 || strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n/\\?#@") {
		return "", ErrInvalid
	}
	value = strings.TrimSuffix(value, ".")
	if value == "" || strings.HasPrefix(value, ".") || strings.Contains(value, "..") || strings.Contains(value, "*") {
		return "", ErrInvalid
	}
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(value))
	if err != nil || ascii == "" || len(ascii) > 253 || strings.ToLower(ascii) != ascii {
		return "", ErrInvalid
	}
	labels := strings.Split(ascii, ".")
	if requireDot && len(labels) < 2 {
		return "", ErrInvalid
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalid
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return "", ErrInvalid
			}
		}
	}
	return ascii, nil
}

func normalizeDomain(value string) (string, error) {
	if ip := net.ParseIP(value); ip != nil {
		return "", ErrInvalid
	}
	return normalizeHostname(value, true)
}

func normalizeOriginHost(value string) (string, error) {
	if strings.TrimSpace(value) != value || value == "" || len(value) > 253 || strings.ContainsAny(value, " \t\r\n/\\?#@") {
		return "", ErrInvalid
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String(), nil
	}
	if strings.EqualFold(value, "localhost") {
		return "localhost", nil
	}
	return normalizeHostname(value, false)
}

func normalizeOrigins(input []OriginInput) ([]Origin, error) {
	if len(input) == 0 || len(input) > 512 {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(input))
	out := make([]Origin, 0, len(input))
	for _, item := range input {
		if item.Weight == 0 {
			item.Weight = 1
		}
		if item.Scheme != "http" && item.Scheme != "https" || item.Port == 0 || item.Port > 65535 || item.Weight > 1000 {
			return nil, ErrInvalid
		}
		host, err := normalizeOriginHost(item.Host)
		if err != nil {
			return nil, err
		}
		hostHeader := item.HostHeader
		if hostHeader == "" && net.ParseIP(host) == nil {
			hostHeader = host
		}
		if hostHeader != "" {
			hostHeader, err = normalizeHostname(hostHeader, false)
			if err != nil || net.ParseIP(hostHeader) != nil {
				return nil, ErrInvalid
			}
		}
		tlsName := ""
		if item.Scheme == "http" {
			if item.TLSName != "" {
				return nil, ErrInvalid
			}
		} else {
			if item.TLSName == "" && net.ParseIP(host) == nil {
				tlsName = host
			} else {
				tlsName, err = normalizeHostname(item.TLSName, false)
				if err != nil {
					return nil, ErrInvalid
				}
			}
		}
		key := fmt.Sprintf("%s|%s|%s|%d", item.Scheme, host, hostHeader, item.Port)
		if seen[key] {
			return nil, ErrConflict
		}
		seen[key] = true
		out = append(out, Origin{Scheme: item.Scheme, Host: host, HostHeader: hostHeader, Port: item.Port, Weight: item.Weight, TLSName: tlsName})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Scheme != b.Scheme {
			return a.Scheme < b.Scheme
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.HostHeader != b.HostHeader {
			return a.HostHeader < b.HostHeader
		}
		if a.Weight != b.Weight {
			return a.Weight < b.Weight
		}
		return a.TLSName < b.TLSName
	})
	return out, nil
}

func normalizeLabel(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > 256 || !utf8.ValidString(value) {
		return "", ErrInvalid
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", ErrInvalid
		}
	}
	return value, nil
}

func validIfMatch(value string, revision uint64) bool {
	if value == "*" {
		return true
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	if value == "" {
		return false
	}
	got, err := strconv.ParseUint(value, 10, 64)
	return err == nil && got == revision
}

func digestOfSnapshot(label string, enabled bool, domains []string, origins []Origin) [32]byte {
	h := sha256.New()
	fmt.Fprintf(h, "cdn-site-v1\n%d\n%s\n", boolByte(enabled), label)
	for _, domain := range domains {
		fmt.Fprintf(h, "D%d:%s\n", len(domain), domain)
	}
	for _, origin := range origins {
		fmt.Fprintf(h, "O%s|%s|%s|%d|%d|%s\n", origin.Scheme, origin.Host, origin.HostHeader, origin.Port, origin.Weight, origin.TLSName)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func boolByte(value bool) byte {
	if value {
		return 1
	}
	return 0
}

func sortedVerifiedDomains(domains []Domain) []string {
	out := make([]string, 0, len(domains))
	for _, domain := range domains {
		if domain.Verified {
			out = append(out, domain.Domain)
		}
	}
	// SQL already orders canonical_name; keep this deterministic for callers
	// that assemble snapshots from values.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// checkedAt is an RFC 3339 UTC timestamp for responses. DB writes remain the
// authority for expiry comparisons.
func checkedAt() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}
