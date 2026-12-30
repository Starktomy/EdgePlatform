package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

var ErrDelivery = errors.New("verification delivery failed")

const (
	registration = "register"
	staffMFA     = "staff_mfa"
	challengeTTL = 5 * time.Minute
	maxAttempts  = 5
)

func (s *Service) Challenge(ctx context.Context, email string) (string, error) {
	email, err := normalizeEmail(email)
	if err != nil {
		return "", err
	}
	result, err := s.issue(ctx, registration, email, nil, 0)
	return result.ChallengeID, err
}

func (s *Service) proof(purpose, email, id, code string, epoch uint64) []byte {
	return s.mac("challenge", purpose, email, id, code, strconv.FormatUint(epoch, 10))
}

func (s *Service) issue(ctx context.Context, purpose, email string, identityID []byte, epoch uint64) (LoginResult, error) {
	if len(s.key) < 32 || s.send == nil {
		return LoginResult{}, errConfig
	}
	// Session identifiers scope factor proofs, never the send budget.
	mailPurpose, _, _ := strings.Cut(purpose, ":")
	if err := s.reserve(ctx, "mail/"+mailPurpose, email, 4); err != nil {
		return LoginResult{}, err
	}
	id := randomBytes(16)
	idText := hex.EncodeToString(id)
	num, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return LoginResult{}, err
	}
	code := fmt.Sprintf("%06d", num.Int64())
	ttlSeconds := int64(challengeTTL.Seconds())
	_, err = s.db.ExecContext(ctx, `INSERT INTO auth_challenges(id,identity_id,purpose,destination_digest,proof_digest,attempts,expires_at)
 VALUES(?,?,?,?,?,0,UTC_TIMESTAMP(6)+INTERVAL ? SECOND)`, id, identityID, purpose, s.mac("destination", email), s.proof(purpose, email, idText, code, epoch), ttlSeconds)
	if err != nil {
		return LoginResult{}, err
	}
	var expires time.Time
	if err = s.db.QueryRowContext(ctx, `SELECT expires_at FROM auth_challenges WHERE id=?`, id).Scan(&expires); err != nil {
		return LoginResult{}, err
	}
	// Factor changes are bound to the initiating session in the database.
	// The transport only receives the public purpose, never a session ID.
	if err = s.send(ctx, email, mailPurpose, code); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_, _ = s.db.ExecContext(cleanup, `DELETE FROM auth_challenges WHERE id=?`, id)
		// Mail errors may contain message bodies or provider credentials.
		return LoginResult{}, ErrDelivery
	}
	return LoginResult{ChallengeID: idText, ExpiresAt: expires}, nil
}

type verified struct {
	id    []byte
	epoch uint64
}

// consume must be the first operation of a fresh transaction. A wrong answer
// commits its attempt counter alone. A successful proof stays locked until the
// caller commits the corresponding account or session change.
func (s *Service) consume(ctx context.Context, tx *sql.Tx, purpose, email, challengeID, code string) (verified, error) {
	if len(s.key) < 32 {
		return verified{}, errConfig
	}
	if len(challengeID) != 32 {
		return verified{}, ErrDenied
	}
	id, err := hex.DecodeString(challengeID)
	if err != nil || hex.EncodeToString(id) != challengeID {
		return verified{}, ErrDenied
	}
	var user verified
	var destination, proof []byte
	err = tx.QueryRowContext(ctx, `SELECT identity_id,destination_digest,proof_digest FROM auth_challenges
 WHERE id=? AND purpose=? AND attempts<? AND consumed_at IS NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`, id, purpose, maxAttempts).Scan(&user.id, &destination, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		return verified{}, ErrDenied
	}
	if err != nil {
		return verified{}, err
	}
	if purpose != registration {
		audience := customer
		if purpose == staffMFA || strings.HasPrefix(purpose, "staff_mfa_") {
			audience = staff
		}
		target := email
		err = tx.QueryRowContext(ctx, `SELECT email_key,auth_epoch FROM identities
 WHERE id=? AND audience=? AND state='active' FOR UPDATE`, user.id, audience).Scan(&email, &user.epoch)
		if errors.Is(err, sql.ErrNoRows) {
			return verified{}, ErrDenied
		}
		if err != nil {
			return verified{}, err
		}
		if strings.HasPrefix(purpose, "staff_mfa_enable:") {
			email, err = factorAddress(staff, email, "enable", target)
			if err != nil {
				return verified{}, err
			}
		}
	}
	if len(code) != 6 || !hmac.Equal(proof, s.proof(purpose, email, challengeID, code, user.epoch)) || !hmac.Equal(destination, s.mac("destination", email)) {
		if _, err = tx.ExecContext(ctx, `UPDATE auth_challenges SET attempts=attempts+1 WHERE id=?`, id); err != nil {
			return verified{}, err
		}
		if err = tx.Commit(); err != nil {
			return verified{}, err
		}
		return verified{}, ErrDenied
	}
	result, err := tx.ExecContext(ctx, `UPDATE auth_challenges SET consumed_at=UTC_TIMESTAMP(6) WHERE id=? AND expires_at>UTC_TIMESTAMP(6)`, id)
	if err != nil {
		return verified{}, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return verified{}, err
	}
	if n != 1 {
		return verified{}, ErrDenied
	}
	return user, nil
}

func (s *Service) VerifyStaff(ctx context.Context, challengeID, code string) (LoginResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LoginResult{}, err
	}
	defer tx.Rollback()
	user, err := s.consume(ctx, tx, staffMFA, "", challengeID, code)
	if err != nil {
		return LoginResult{}, err
	}
	return s.startSession(ctx, tx, staff, user)
}
