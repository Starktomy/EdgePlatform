package fleet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/go-sql-driver/mysql"
)

var discoveryPrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

const (
	discoveryCreateAction = "machine.discovery.create"
	discoveryRevokeAction = "machine.discovery.revoke"
)

type DiscoveryToken struct {
	ID          string     `json:"id"`
	NamePrefix  string     `json:"name_prefix"`
	FaultDomain string     `json:"fault_domain"`
	MaxUses     uint32     `json:"max_uses"`
	UsedCount   uint32     `json:"used_count"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type DiscoveryTokenInput struct {
	NamePrefix  string
	FaultDomain string
	MaxUses     uint32
	ExpiresAt   time.Time
}

type IssuedDiscoveryToken struct {
	DiscoveryToken
	Value     string   `json:"value"`
	Endpoints []string `json:"endpoints"`
}

func validDiscoveryPrefix(v string) bool {
	return discoveryPrefixPattern.MatchString(v)
}

func (s *Service) DiscoveryTokens(ctx context.Context, cursor string, limit int, active bool) ([]DiscoveryToken, error) {
	if limit < 1 || limit > 100 || cursor != "" && !validID(cursor) {
		return nil, ErrInvalid
	}
	query := `SELECT LOWER(HEX(id)),name_prefix,fault_domain,max_uses,used_count,expires_at,revoked_at,created_at
 FROM discovery_tokens WHERE org_id=UNHEX(?)`
	args := []any{scope}
	if active {
		query += " AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) AND used_count<max_uses"
	}
	if cursor != "" {
		query += ` AND (created_at,id)<((SELECT created_at FROM discovery_tokens WHERE id=UNHEX(?) AND org_id=UNHEX(?)),UNHEX(?))`
		args = append(args, cursor, scope, cursor)
	}
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY created_at DESC,id DESC LIMIT ?", append(args, limit+1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DiscoveryToken{}
	for rows.Next() {
		var item DiscoveryToken
		var revoked sql.NullTime
		if err := rows.Scan(&item.ID, &item.NamePrefix, &item.FaultDomain, &item.MaxUses, &item.UsedCount, &item.ExpiresAt, &revoked, &item.CreatedAt); err != nil {
			return nil, err
		}
		if revoked.Valid {
			t := revoked.Time.UTC()
			item.RevokedAt = &t
		}
		item.ExpiresAt = item.ExpiresAt.UTC()
		item.CreatedAt = item.CreatedAt.UTC()
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) CreateDiscoveryToken(ctx context.Context, actor, key, requestID string, input DiscoveryTokenInput) (DiscoveryToken, string, error) {
	ttl := time.Until(input.ExpiresAt)
	if !validID(actor) || !validID(requestID) || key == "" || len(key) > 96 ||
		!validDiscoveryPrefix(input.NamePrefix) || !validText(input.FaultDomain, 96) ||
		input.MaxUses < 1 || input.MaxUses > 100 || ttl <= 0 || ttl > 24*time.Hour {
		return DiscoveryToken{}, "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return DiscoveryToken{}, "", err
	}
	defer tx.Rollback()

	var ok int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='machine' AND i.state='active'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6)) FOR UPDATE`, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return DiscoveryToken{}, "", ErrDenied
	}
	if err != nil {
		return DiscoveryToken{}, "", err
	}

	raw, err := json.Marshal(input)
	if err != nil {
		return DiscoveryToken{}, "", ErrInvalid
	}
	digest := sha256.Sum256(raw)
	var existing []byte
	var existingRef string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`,
		actor, scope, discoveryCreateAction, key).Scan(&existing, &existingRef)
	if err == nil {
		// Never return a plaintext discovery token a second time.
		return DiscoveryToken{}, "", ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return DiscoveryToken{}, "", err
	}

	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return DiscoveryToken{}, "", err
	}
	tokenHash := sha256.Sum256(token)
	tokenID := id()
	now := time.Now().UTC().Truncate(time.Microsecond)
	expires := input.ExpiresAt.UTC().Truncate(time.Microsecond)

	_, err = tx.ExecContext(ctx, `INSERT INTO discovery_tokens(id,org_id,token_digest,name_prefix,fault_domain,max_uses,used_count,expires_at,created_by,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,0,?,UNHEX(?),?)`,
		tokenID, scope, tokenHash[:], input.NamePrefix, input.FaultDomain, input.MaxUses, expires, actor, now)
	if err != nil {
		var dbErr *mysql.MySQLError
		if errors.As(err, &dbErr) && dbErr.Number == 1062 {
			return DiscoveryToken{}, "", ErrConflict
		}
		return DiscoveryToken{}, "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		id(), actor, scope, discoveryCreateAction, key, digest[:], tokenID)
	if err != nil {
		return DiscoveryToken{}, "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		id(), scope, actor, discoveryCreateAction, tokenID, requestID, digest[:])
	if err != nil {
		return DiscoveryToken{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return DiscoveryToken{}, "", err
	}
	return DiscoveryToken{
		ID:          tokenID,
		NamePrefix:  input.NamePrefix,
		FaultDomain: input.FaultDomain,
		MaxUses:     input.MaxUses,
		UsedCount:   0,
		ExpiresAt:   expires,
		CreatedAt:   now,
	}, base64.RawURLEncoding.EncodeToString(token), nil
}

func (s *Service) RevokeDiscoveryToken(ctx context.Context, actor, key, requestID, tokenID string) error {
	if !validID(actor) || !validID(requestID) || !validID(tokenID) || key == "" || len(key) > 96 {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var ok int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='machine' AND i.state='active'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6)) FOR UPDATE`, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}

	digest := sha256.Sum256([]byte(tokenID))
	var stored []byte
	var ref string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`,
		actor, scope, discoveryRevokeAction, key).Scan(&stored, &ref)
	if err == nil {
		if !bytes.Equal(stored, digest[:]) || ref != tokenID {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	res, err := tx.ExecContext(ctx, `UPDATE discovery_tokens SET revoked_at=UTC_TIMESTAMP(6)
 WHERE id=UNHEX(?) AND org_id=UNHEX(?) AND revoked_at IS NULL`, tokenID, scope)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM discovery_tokens WHERE id=UNHEX(?) AND org_id=UNHEX(?)`, tokenID, scope).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		id(), actor, scope, discoveryRevokeAction, key, digest[:], tokenID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		id(), scope, actor, discoveryRevokeAction, tokenID, requestID, digest[:])
	if err != nil {
		return err
	}
	return tx.Commit()
}
