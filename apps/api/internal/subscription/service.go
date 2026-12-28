// Package subscription owns customer subscription credentials and sing-box
// client configuration delivery. It does not start or link a proxy data plane.
package subscription

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

const (
	// SubscriptionRealmID is the shared authentication realm for subscription
	// identities. It is separate from the forward-proxy realm.
	SubscriptionRealmID   = "a7f2e0b1c3d44e5f8a9b0c1d2e3f4a5b"
	subscriptionRealmName = "edge-subscription-singbox"
)

var (
	ErrInvalid          = errors.New("invalid subscription request")
	ErrDenied           = errors.New("subscription action denied")
	ErrNotFound         = errors.New("subscription or token not found")
	ErrConflict         = errors.New("subscription state or key conflict")
	ErrExpired          = errors.New("subscription has expired")
	ErrUnavailable      = errors.New("subscription delivery is unavailable")
	ErrNoReadyEndpoints = errors.New("no ready subscription endpoints")
)

type Service struct {
	db     *sql.DB
	secret []byte
}

func New(db *sql.DB, secret []byte) (*Service, error) {
	if db == nil || len(secret) < 32 {
		return nil, ErrInvalid
	}
	return &Service{db: db, secret: bytes.Clone(secret)}, nil
}

type Subscription struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	Format               string `json:"format"`
	ExpiresAt            string `json:"expires_at,omitempty"`
	State                string `json:"state"`
	CredentialGeneration string `json:"credential_generation"`
	ReadyEndpoints       int    `json:"ready_endpoints"`
}

type CreateInput struct {
	EntitlementID string
	Name          string
	Format        string
	ExpiresAt     *time.Time
}

type Issued struct {
	ID        string `json:"id"`
	Value     string `json:"value"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type requestIDKey struct{}

// WithRequestID attaches the canonical HTTP request ID to audit entries.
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

func validName(value string) bool {
	return len(value) > 0 && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 256 &&
		strings.TrimSpace(value) == value && !strings.ContainsRune(value, 0) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validFormat(value string) bool { return value == "sing-box" }

func begin(ctx context.Context, db *sql.DB, write bool) (*sql.Tx, error) {
	var options *sql.TxOptions
	if write {
		options = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return db.BeginTx(ctx, options)
}

type access struct {
	orgID        string
	role         string
	projectRole  bool
	projectAdmin bool
}

func (a access) canRead() bool  { return a.role == "owner" || a.role == "admin" || a.projectRole }
func (a access) canWrite() bool { return a.role == "owner" || a.role == "admin" || a.projectAdmin }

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
	return a, nil
}

func dbNowMs(ctx context.Context, tx *sql.Tx) (int64, error) {
	var value int64
	err := tx.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(MICROSECOND,
 '1970-01-01 00:00:00',UTC_TIMESTAMP(6)) DIV 1000`).Scan(&value)
	return value, err
}

func contractUntil(ctx context.Context, tx *sql.Tx, entitlement, project string, lock bool) (int64, error) {
	query := `SELECT TIMESTAMPDIFF(MICROSECOND,
 '1970-01-01 00:00:00',c.valid_until) DIV 1000,
 c.valid_until>UTC_TIMESTAMP(6)
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND e.project_id=UNHEX(?) AND e.kind='subscription'
 AND e.state='active' AND c.state='active'`
	if lock {
		query += " FOR UPDATE"
	}
	var until int64
	var active bool
	err := tx.QueryRowContext(ctx, query, entitlement, project).Scan(&until, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if !active {
		return 0, ErrExpired
	}
	return until, nil
}

// invalidateSingboxEntitlement advances affected machine releases so a newly
// created, rotated, or revoked subscription is compiled on the next control
// poll. The assignment version moves with the control version, preventing the
// subscription renderer from advertising a plan the worker has not confirmed.
func invalidateSingboxEntitlement(ctx context.Context, tx *sql.Tx, entitlement string) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sc.machine_id
 FROM singbox_controls sc
 JOIN proxy_endpoint_placements pl ON pl.machine_id=sc.machine_id AND pl.enabled=TRUE
 JOIN proxy_group_members gm ON gm.endpoint_id=pl.endpoint_id
 JOIN proxy_group_rights gr ON gr.group_id=gm.group_id
 WHERE gr.entitlement_id=UNHEX(?) ORDER BY sc.machine_id FOR UPDATE`, entitlement)
	if err != nil {
		return err
	}
	var machines [][]byte
	for rows.Next() {
		var machine []byte
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return err
		}
		machines = append(machines, append([]byte(nil), machine...))
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, machine := range machines {
		var revision uint64
		if err := tx.QueryRowContext(ctx, `SELECT revision FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, machine).Scan(&revision); errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		if revision == ^uint64(0) {
			return ErrConflict
		}
		revision++
		if _, err := tx.ExecContext(ctx, `UPDATE singbox_controls SET revision=?,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=?`, revision, machine); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE assignments
 SET desired_rev=?,state=IF(active_rev=0,'preparing',IF(state='failed','preparing','degraded'))
 WHERE id=? AND machine_id=? AND module=4 AND retired_at IS NULL`, revision, machine, machine); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureRealm(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT IGNORE INTO proxy_realms(id,name,allowed_protocols,revision)
 VALUES(UNHEX(?),?,'["vless","shadowsocks","trojan","vmess","hysteria","hysteria2","tuic","anytls","naive","mieru"]',1)`,
		SubscriptionRealmID, subscriptionRealmName)
	return err
}

func isDuplicate(err error) bool {
	var dbErr *mysql.MySQLError
	return errors.As(err, &dbErr) && dbErr.Number == 1062
}

func idempotency(ctx context.Context, tx *sql.Tx, actor, scope, action, key string, digest [32]byte) (bool, []byte, error) {
	if !validID(actor) || !validID(scope) || action == "" || !validKey(key) {
		return false, nil, ErrInvalid
	}
	var prior, result []byte
	err := tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`,
		actor, scope, action, key).Scan(&prior, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil, nil
	}
	if err != nil {
		return false, nil, err
	}
	if !bytes.Equal(prior, digest[:]) {
		return true, nil, ErrConflict
	}
	return true, result, nil
}

func saveIdempotency(ctx context.Context, tx *sql.Tx, actor, scope, action, key string, digest [32]byte, result []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		mustNewID(), actor, scope, action, key, digest[:], result)
	return err
}

func mustNewID() string {
	id, err := newID()
	if err != nil {
		panic(err)
	}
	return id
}

func recordAudit(ctx context.Context, tx *sql.Tx, org, actor, action string, resource []byte, digest [32]byte) error {
	request := auditRequestID(ctx)
	_, err := tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,UNHEX(?),?,UTC_TIMESTAMP(6))`,
		request, org, actor, action, resource, request, digest[:])
	return err
}

func formatMillis(value int64) string {
	if value <= 0 {
		return ""
	}
	return time.UnixMilli(value).UTC().Format(time.RFC3339Nano)
}

func tokenDigest(token string) ([32]byte, error) {
	var zero [32]byte
	raw, err := decodeToken(token)
	if err != nil || len(raw) != 32 {
		return zero, ErrNotFound
	}
	return sha256.Sum256(raw), nil
}

func newToken() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	return encodeToken(raw[:]), sha256.Sum256(raw[:]), nil
}

// encodeToken and decodeToken keep subscription tokens URL-safe and opaque.
func encodeToken(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeToken(value string) ([]byte, error) {
	if len(value) != 43 {
		return nil, ErrNotFound
	}
	out, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, ErrNotFound
	}
	return out, nil
}
