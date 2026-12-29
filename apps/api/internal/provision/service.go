// Package provision owns operator-managed sing-box subscription services,
// endpoints, placements, access grants, and encrypted machine release snapshots.
package provision

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
)

const (
	// PlatformScopeID is the fixed platform organization used for staff-owned
	// proxy catalog and release records.
	PlatformScopeID = "00000000000000000000000000000001"
	// SubscriptionRealmID matches the shared realm used by subscription token
	// delivery and the sing-box worker access parser.
	SubscriptionRealmID   = "a7f2e0b1c3d44e5f8a9b0c1d2e3f4a5b"
	subscriptionRealmName = "edge-subscription-singbox"
)

var (
	ErrInvalid      = errors.New("invalid proxy provisioning request")
	ErrDenied       = errors.New("proxy provisioning action denied")
	ErrNotFound     = errors.New("proxy provisioning resource not found")
	ErrConflict     = errors.New("proxy provisioning conflict")
	ErrCredential   = errors.New("machine credential unavailable")
	ErrPrecondition = errors.New("proxy provisioning revision mismatch")
)

// RuleError carries a stable operator-facing reason while preserving sentinel
// semantics for HTTP response classification.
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

func mustNewID() string {
	id, err := newID()
	if err != nil {
		panic(err)
	}
	return id
}

func validID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func decodeID(value string) ([]byte, error) {
	if !validID(value) {
		return nil, ErrInvalid
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 16 {
		return nil, ErrInvalid
	}
	return raw, nil
}

func validKey(value string) bool {
	return len(value) > 0 && len(value) <= 96 && strings.TrimSpace(value) == value && !strings.ContainsAny(value, " \t\r\n")
}

func validName(value string, limit int) bool {
	return len(value) > 0 && utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit &&
		strings.TrimSpace(value) == value && !strings.ContainsRune(value, 0) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func decodeHex32(value string) ([]byte, error) {
	if len(value) != 64 || strings.ToLower(value) != value {
		return nil, ErrInvalid
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, ErrInvalid
	}
	return raw, nil
}

func begin(ctx context.Context, db *sql.DB, write bool) (*sql.Tx, error) {
	var options *sql.TxOptions
	if write {
		options = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return db.BeginTx(ctx, options)
}

func authorizeStaff(ctx context.Context, tx *sql.Tx, actor string, lock bool) error {
	if !validID(actor) {
		return ErrInvalid
	}
	query := `SELECT 1 FROM staff_roles r
 JOIN identities i ON i.id=r.identity_id AND i.audience='staff' AND i.state='active'
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='proxy'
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

func isDuplicate(err error) bool {
	var duplicate *mysql.MySQLError
	return errors.As(err, &duplicate) && duplicate.Number == 1062
}

func idempotency(ctx context.Context, tx *sql.Tx, actor, action, key string, digest [32]byte) (bool, []byte, error) {
	if !validID(actor) || action == "" || !validKey(key) {
		return false, nil, ErrInvalid
	}
	var prior, result []byte
	err := tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`,
		actor, PlatformScopeID, action, []byte(key)).Scan(&prior, &result)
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

func saveIdempotency(ctx context.Context, tx *sql.Tx, actor, action, key string, digest [32]byte, result []byte) error {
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
		rowID, actor, PlatformScopeID, action, []byte(key), digest[:], result)
	if isDuplicate(err) {
		return ErrConflict
	}
	return err
}

func recordAudit(ctx context.Context, tx *sql.Tx, actor, action string, resource []byte, digest [32]byte) error {
	if len(resource) != 16 {
		return ErrInvalid
	}
	reqID := auditRequestID(ctx)
	_, err := tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,UNHEX(?),?,UTC_TIMESTAMP(6))`,
		mustNewID(), PlatformScopeID, actor, action, resource, reqID, digest[:])
	return err
}

func encodeRevision(id string, revision uint64) ([]byte, error) {
	raw, err := decodeID(id)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 24)
	copy(out[:16], raw)
	binary.BigEndian.PutUint64(out[16:], revision)
	return out, nil
}

func decodeRevision(raw []byte) (string, uint64, error) {
	if len(raw) != 24 {
		return "", 0, ErrInvalid
	}
	return hex.EncodeToString(raw[:16]), binary.BigEndian.Uint64(raw[16:]), nil
}

func formatMillis(value int64) string {
	return time.UnixMilli(value).UTC().Format("2006-01-02T15:04:05.000000Z")
}

func digestJSON(parts ...any) ([32]byte, error) {
	raw, err := json.Marshal(parts)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}

func (s *Service) staffPage(ctx context.Context, actor, after string, limit int) (*sql.Tx, error) {
	if limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Service) writeResource(ctx context.Context, actor, key, action string, input any, apply func(*sql.Tx) (string, error)) (string, error) {
	if !validKey(key) {
		return "", ErrInvalid
	}
	digest, err := digestJSON(action, input)
	if err != nil {
		return "", err
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return "", err
	}
	found, prior, err := idempotency(ctx, tx, actor, action, key, digest)
	if err != nil {
		return "", err
	}
	if found {
		if len(prior) != 16 {
			return "", ErrConflict
		}
		return hex.EncodeToString(prior), nil
	}
	id, err := apply(tx)
	if isDuplicate(err) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	raw := mustDecode(id)
	if err = saveIdempotency(ctx, tx, actor, action, key, digest, raw); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, actor, action, raw, digest); err != nil {
		return "", err
	}
	return id, tx.Commit()
}
