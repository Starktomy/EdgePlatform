package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type SessionInfo struct {
	ID         string    `json:"id"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

func parseID(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != s {
		return nil, ErrInvalid
	}
	return b, nil
}

func (s *Service) CustomerSessions(ctx context.Context, actor, after string, limit int) ([]SessionInfo, error) {
	id, err := parseID(actor)
	if err != nil || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	var cursor []byte
	if after != "" {
		cursor, err = parseID(after)
		if err != nil {
			return nil, err
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(l.id)),l.last_seen_at,l.expires_at
 FROM login_sessions l JOIN identities i ON i.id=l.identity_id AND i.audience=l.audience AND i.auth_epoch=l.auth_epoch
 WHERE l.identity_id=? AND l.audience='customer' AND i.state='active' AND l.revoked_at IS NULL
 AND l.expires_at>UTC_TIMESTAMP(6) AND (? IS NULL OR l.id>?) ORDER BY l.id LIMIT ?`, id, cursor, cursor, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SessionInfo, 0, limit+1)
	for rows.Next() {
		var item SessionInfo
		if err := rows.Scan(&item.ID, &item.LastSeenAt, &item.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) RevokeCustomerSession(ctx context.Context, actor, session string) error {
	id, err := parseID(actor)
	if err != nil {
		return err
	}
	target, err := parseID(session)
	if err != nil {
		return err
	}
	// Unknown and foreign IDs have the same idempotent outcome.
	_, err = s.db.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE id=? AND identity_id=? AND audience='customer' AND revoked_at IS NULL`, target, id)
	return err
}

func (s *Service) RecoverPassword(ctx context.Context, challengeID, code, password string) error {
	if !validPassword(password) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	user, err := s.consume(ctx, tx, recovery, "", challengeID, code)
	if err != nil {
		return err
	}
	return s.replacePassword(ctx, tx, user, password, nil)
}

func (s *Service) ChangePassword(ctx context.Context, token, oldPassword, newPassword string) error {
	if !validPassword(newPassword) || newPassword == oldPassword {
		return ErrInvalid
	}
	if !validPassword(oldPassword) || len(token) != 43 {
		return ErrDenied
	}
	digest := sha256.Sum256([]byte(token))
	var user verified
	var hash []byte
	const lookup = `SELECT i.id,i.auth_epoch,i.password_hash FROM identities i
 JOIN login_sessions l ON l.identity_id=i.id AND l.audience=i.audience AND l.auth_epoch=i.auth_epoch
 WHERE l.token_digest=? AND l.revoked_at IS NULL AND l.expires_at>UTC_TIMESTAMP(6)
 AND i.audience='customer' AND i.state='active'`
	err := s.db.QueryRowContext(ctx, lookup, digest[:]).Scan(&user.id, &user.epoch, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(oldPassword)) != nil {
		return ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return s.replacePassword(ctx, tx, user, newPassword, digest[:])
}

// Bind password replacement, epoch invalidation, session revocation and
// notification to one commit. The new epoch invalidates every older proof.
func (s *Service) replacePassword(ctx context.Context, tx *sql.Tx, user verified, password string, session []byte) error {
	if len(s.key) < 32 || s.send == nil {
		return errConfig
	}
	var email string
	err := tx.QueryRowContext(ctx, `SELECT email_key FROM identities
 WHERE id=? AND audience='customer' AND state='active' AND auth_epoch=? FOR UPDATE`, user.id, user.epoch).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	// Take the account lock before the session lock in both password flows.
	if session != nil {
		var active int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM login_sessions WHERE token_digest=? AND identity_id=?
 AND audience='customer' AND auth_epoch=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`,
			session, user.id, user.epoch).Scan(&active)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrDenied
		}
		if err != nil {
			return err
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), passwordCost)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE identities SET password_hash=?,auth_epoch=auth_epoch+1
 WHERE id=? AND audience='customer' AND auth_epoch=? AND state='active'`, hash, user.id, user.epoch); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE identity_id=? AND audience='customer' AND revoked_at IS NULL`, user.id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO customer_security_mail
 (id,identity_id,auth_epoch,purpose,destination_digest,state,created_at,expires_at,next_try)
 VALUES(?,?,?,'password_changed',?,'queued',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 1 DAY,UTC_TIMESTAMP(6))`,
		randomBytes(16), user.id, user.epoch+1, s.mac("destination", email)); err != nil {
		return err
	}
	return tx.Commit()
}
