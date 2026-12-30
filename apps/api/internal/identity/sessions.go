package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func validAudience(audience string) bool { return audience == customer || audience == staff }

type passwordCheck struct {
	verified
	email string
	mfa   bool
}

// Shared by login and the narrowly scoped first-mail setup. Callers must
// complete their own second factor before authorizing an action.
func (s *Service) checkPassword(ctx context.Context, audience, email, password string) (passwordCheck, error) {
	if len(s.key) < 32 {
		return passwordCheck{}, errConfig
	}
	email, err := normalizeEmail(email)
	if err != nil || !validAudience(audience) {
		return passwordCheck{}, ErrInvalid
	}
	if !validPassword(password) {
		return passwordCheck{}, ErrDenied
	}
	// Reserve before user lookup and bcrypt. Unknown and inactive accounts
	// consume exactly the same budget as active ones.
	if err := s.reserve(ctx, "login/"+audience, email, 10); err != nil {
		return passwordCheck{}, err
	}
	var user verified
	var hash []byte
	var mfa bool
	err = s.db.QueryRowContext(ctx, `SELECT i.id,i.password_hash,i.auth_epoch,`+hasEmailFactor+` FROM identities i
 WHERE i.audience=? AND i.email_key=? AND i.state='active'`, audience, email).Scan(&user.id, &hash, &user.epoch, &mfa)
	if errors.Is(err, sql.ErrNoRows) {
		// Also perform a password derivation when no active identity exists.
		_, _ = bcrypt.GenerateFromPassword([]byte(password), passwordCost)
		return passwordCheck{}, ErrDenied
	}
	if err != nil {
		return passwordCheck{}, err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		return passwordCheck{}, ErrDenied
	}
	return passwordCheck{verified: user, email: email, mfa: mfa}, nil
}

// Login never issues a staff session on password verification alone.
func (s *Service) Login(ctx context.Context, audience, email, password string) (LoginResult, error) {
	check, err := s.checkPassword(ctx, audience, email, password)
	if err != nil {
		return LoginResult{}, err
	}
	user, email, mfa := check.verified, check.email, check.mfa
	if audience == staff {
		return s.issue(ctx, staffMFA, email, user.id, user.epoch)
	}
	if mfa {
		return s.issue(ctx, customerMFA, email, user.id, user.epoch)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	return s.startSession(ctx, tx, audience, user)
}

func (s *Service) startSession(ctx context.Context, tx *sql.Tx, audience string, user verified) (LoginResult, error) {
	lifetime := 24 * time.Hour
	if audience == staff {
		lifetime = 8 * time.Hour
	}
	ttlSeconds := int64(lifetime.Seconds())
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	digest := sha256.Sum256([]byte(token))
	sessionID := randomBytes(16)
	// Re-check both identity state and revocation generation after bcrypt or MFA.
	result, err := tx.ExecContext(ctx, `INSERT INTO login_sessions(id,identity_id,audience,token_digest,auth_epoch,last_seen_at,expires_at)
 SELECT ?,id,audience,?,auth_epoch,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL ? SECOND FROM identities
 WHERE id=? AND audience=? AND auth_epoch=? AND state='active'`, sessionID, digest[:], ttlSeconds, user.id, audience, user.epoch)
	if err != nil {
		return LoginResult{}, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return LoginResult{}, err
	}
	if n != 1 {
		return LoginResult{}, ErrDenied
	}
	var expires time.Time
	if err = tx.QueryRowContext(ctx, `SELECT expires_at FROM login_sessions WHERE id=?`, sessionID).Scan(&expires); err != nil {
		return LoginResult{}, err
	}
	if err = tx.Commit(); err != nil {
		return LoginResult{}, err
	}
	return LoginResult{Token: token, CSRFToken: s.csrf(audience, token), ExpiresAt: expires}, nil
}

func (s *Service) Authenticate(ctx context.Context, audience, token string) (Principal, error) {
	if len(s.key) < 32 {
		return Principal{}, errConfig
	}
	if !validAudience(audience) || len(token) != 43 {
		return Principal{}, ErrDenied
	}
	digest := sha256.Sum256([]byte(token))
	var identityID, sessionID []byte
	var email, name, locale string
	var revision uint64
	var mfa bool
	err := s.db.QueryRowContext(ctx, `SELECT i.id,i.email_key,s.id,COALESCE(i.display_name,''),i.locale,i.profile_version,`+hasEmailFactor+` FROM login_sessions s
 JOIN identities i ON i.id=s.identity_id AND i.audience=s.audience AND i.auth_epoch=s.auth_epoch
 WHERE s.token_digest=? AND s.audience=? AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6)
 AND i.state='active'`, digest[:], audience).Scan(&identityID, &email, &sessionID, &name, &locale, &revision, &mfa)
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrDenied
	}
	if err != nil {
		return Principal{}, err
	}
	roles, err := s.roles(ctx, audience, identityID)
	if err != nil {
		return Principal{}, err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE login_sessions SET last_seen_at=UTC_TIMESTAMP(6)
 WHERE id=? AND revoked_at IS NULL AND last_seen_at<UTC_TIMESTAMP(6)-INTERVAL 5 MINUTE`, sessionID)
	if err != nil {
		return Principal{}, err
	}
	if name == "" {
		name, _, _ = strings.Cut(email, "@")
	}
	return Principal{ID: hex.EncodeToString(identityID), SessionID: hex.EncodeToString(sessionID),
		Email: email, Name: name, Locale: locale, ProfileVersion: revision, EmailMFA: audience == staff || mfa, CSRFToken: s.csrf(audience, token), Roles: roles}, nil
}

// Customer role labels are for the profile display only. Every resource query
// must authorize membership in that particular organization or project.
func (s *Service) roles(ctx context.Context, audience string, id []byte) ([]string, error) {
	query := `SELECT DISTINCT role_key FROM memberships WHERE user_id=? ORDER BY role_key`
	if audience == staff {
		query = `SELECT DISTINCT role_key FROM staff_roles WHERE identity_id=? AND audience='staff'
  AND scope_id=UNHEX(REPEAT('00',16)) AND (valid_until IS NULL OR valid_until>UTC_TIMESTAMP(6)) ORDER BY role_key`
	}
	rows, err := s.db.QueryContext(ctx, query, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := make([]string, 0)
	for rows.Next() {
		var r string
		if err = rows.Scan(&r); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

// Logout is idempotent and cannot revoke a session in the other audience.
func (s *Service) Logout(ctx context.Context, audience, token string) error {
	if !validAudience(audience) || len(token) != 43 {
		return ErrDenied
	}
	digest := sha256.Sum256([]byte(token))
	_, err := s.db.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE audience=? AND token_digest=? AND revoked_at IS NULL`, audience, digest[:])
	return err
}
