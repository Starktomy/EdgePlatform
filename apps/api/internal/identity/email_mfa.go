package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

const (
	customerMFA = "customer_mfa"
	// i is the identity row in the same statement as the authentication epoch.
	hasEmailFactor = `EXISTS(SELECT 1 FROM identity_factors f WHERE f.active_email_identity=i.id)`
)

type confirmedSession struct {
	verified
	email     string
	sessionID string
	digest    []byte
	mfa       bool
}

func (s *Service) confirmSession(ctx context.Context, audience, token, password string) (confirmedSession, error) {
	if !validAudience(audience) || !validPassword(password) || len(token) != 43 {
		return confirmedSession{}, ErrDenied
	}
	digest := sha256.Sum256([]byte(token))
	result := confirmedSession{digest: digest[:]}
	var hash []byte
	const lookup = `SELECT i.id,i.auth_epoch,i.password_hash,i.email_key,LOWER(HEX(l.id)),` + hasEmailFactor + `
 FROM identities i JOIN login_sessions l ON l.identity_id=i.id AND l.audience=i.audience AND l.auth_epoch=i.auth_epoch
 WHERE l.token_digest=? AND l.revoked_at IS NULL AND l.expires_at>UTC_TIMESTAMP(6)
 AND i.audience=? AND i.state='active'`
	err := s.db.QueryRowContext(ctx, lookup, digest[:], audience).Scan(&result.id, &result.epoch, &hash, &result.email, &result.sessionID, &result.mfa)
	if errors.Is(err, sql.ErrNoRows) {
		return confirmedSession{}, ErrDenied
	}
	if err != nil {
		return confirmedSession{}, err
	}
	if err := s.reserve(ctx, "password-confirm", result.email, 6); err != nil {
		return confirmedSession{}, err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		return confirmedSession{}, ErrDenied
	}
	return result, nil
}

// Always lock the identity before its session. The token is checked again
// inside the write transaction after password or email verification.
func lockSession(ctx context.Context, tx *sql.Tx, audience string, user verified, digest []byte) (string, error) {
	var id []byte
	err := tx.QueryRowContext(ctx, `SELECT id FROM login_sessions WHERE token_digest=? AND identity_id=?
 AND audience=? AND auth_epoch=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`,
		digest, user.id, audience, user.epoch).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDenied
	}
	return hex.EncodeToString(id), err
}

func (s *Service) BeginCustomerMFA(ctx context.Context, token, password, action string) (string, error) {
	return s.BeginMFA(ctx, customer, token, password, action, "")
}

// Only a generated login can replace its reserved address during enrollment.
// A disable operation always goes to the enrolled address.
func factorAddress(audience, current, action, target string) (string, error) {
	if audience == staff && action == "enable" && strings.HasSuffix(current, "@edge.invalid") {
		address, err := normalizeEmail(target)
		if err != nil || strings.HasSuffix(address, ".invalid") {
			return "", ErrInvalid
		}
		return address, nil
	}
	if target != "" {
		return "", ErrInvalid
	}
	return current, nil
}

func (s *Service) BeginMFA(ctx context.Context, audience, token, password, action, target string) (string, error) {
	if action != "enable" && action != "disable" {
		return "", ErrInvalid
	}
	session, err := s.confirmSession(ctx, audience, token, password)
	if err != nil {
		return "", err
	}
	if session.mfa == (action == "enable") {
		return "", ErrConflict
	}
	address, err := factorAddress(audience, session.email, action, target)
	if err != nil {
		return "", err
	}
	res, err := s.issue(ctx, audience+"_mfa_"+action+":"+session.sessionID, address, session.id, session.epoch)
	return res.ChallengeID, err
}

func (s *Service) SetCustomerMFA(ctx context.Context, token, sessionID, action, id, code string) error {
	return s.SetMFA(ctx, customer, token, sessionID, action, id, code, "")
}

func (s *Service) SetMFA(ctx context.Context, audience, token, sessionID, action, id, code, target string) error {
	if !validAudience(audience) || target != "" && (audience != staff || action != "enable") {
		return ErrInvalid
	}
	if action != "enable" && action != "disable" {
		return ErrInvalid
	}
	if _, err := parseID(sessionID); err != nil || len(token) != 43 {
		return ErrDenied
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	user, err := s.consume(ctx, tx, audience+"_mfa_"+action+":"+sessionID, target, id, code)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token))
	active, err := lockSession(ctx, tx, audience, user, digest[:])
	if err != nil {
		return err
	}
	if active != sessionID {
		return ErrDenied
	}
	var enabled bool
	err = tx.QueryRowContext(ctx, "SELECT "+hasEmailFactor+" FROM identities i WHERE i.id=?", user.id).Scan(&enabled)
	if err != nil {
		return err
	}
	if enabled == (action == "enable") {
		return ErrConflict
	}
	if action == "enable" {
		if target != "" {
			address, err := normalizeEmail(target)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, "UPDATE identities SET email_key=?,profile_version=profile_version+1 WHERE id=? AND audience='staff'", address, user.id); err != nil {
				var duplicate *mysql.MySQLError
				if errors.As(err, &duplicate) && duplicate.Number == 1062 {
					return ErrConflict
				}
				return err
			}
		}
		err = addEmailFactor(ctx, tx, user.id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE identity_factors SET disabled_at=UTC_TIMESTAMP(6)
 WHERE identity_id=? AND kind='email' AND disabled_at IS NULL`, user.id)
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE identities SET auth_epoch=auth_epoch+1 WHERE id=?", user.id); err != nil {
		return err
	}
	if err = revokeSessions(ctx, tx, user.id); err != nil {
		return err
	}
	return tx.Commit()
}

func addEmailFactor(ctx context.Context, tx *sql.Tx, id []byte) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO identity_factors(id,identity_id,kind,material_ref,enrolled_at) VALUES(?,?,'email','identities.email_key',UTC_TIMESTAMP(6))", randomBytes(16), id)
	return err
}

func revokeSessions(ctx context.Context, tx *sql.Tx, id []byte) error {
	_, err := tx.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE identity_id=? AND revoked_at IS NULL`, id)
	return err
}

func (s *Service) VerifyCustomer(ctx context.Context, id, code string) (LoginResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	user, err := s.consume(ctx, tx, customerMFA, "", id, code)
	if err != nil {
		return LoginResult{}, err
	}
	// Any factor change increments the epoch, so a proof cannot survive a
	// disable/enable cycle or the completion of account recovery.
	return s.startSession(ctx, tx, customer, user)
}
