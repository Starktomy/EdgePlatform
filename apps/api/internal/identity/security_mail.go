package identity

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/go-sql-driver/mysql"
)

const recovery = "recover"

var ErrThrottled = errors.New("too many authentication requests")

// A random 128-bit challenge ID and the customer web key let another
// replica deliver the same code on retry without storing the code in SQL.
func (s *Service) recoveryCode(id, email string, epoch uint64) string {
	digest := s.mac("customer-recovery-code", id, email, strconv.FormatUint(epoch, 10))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(digest[:8])%1_000_000)
}

func (s *Service) RecoveryChallenge(ctx context.Context, address string) (string, error) {
	if len(s.key) < 32 || s.send == nil {
		return "", errConfig
	}
	email, err := normalizeEmail(address)
	if err != nil {
		return "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var user verified
	err = tx.QueryRowContext(ctx, `SELECT id,auth_epoch FROM identities
 WHERE audience='customer' AND email_key=? AND state='active'`, email).Scan(&user.id, &user.epoch)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	// Issue an opaque ID and consume the same per-address minute bucket even
	// for inactive and unknown identities. Neither case queues actual email.
	id := randomBytes(16)
	idText := hex.EncodeToString(id)
	destination := s.mac("destination", email)
	code := s.recoveryCode(idText, email, user.epoch)
	expires := int(challengeTTL / time.Second)
	if _, err = tx.ExecContext(ctx, `INSERT INTO auth_challenges
 (id,identity_id,purpose,destination_digest,proof_digest,attempts,expires_at)
 VALUES(?,?,?,?,?,0,UTC_TIMESTAMP(6)+INTERVAL ? SECOND)`,
		id, user.id, recovery, destination, s.proof(recovery, email, idText, code, user.epoch), expires); err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO customer_security_mail
 (id,identity_id,auth_epoch,purpose,destination_digest,recovery_minute,state,created_at,expires_at,next_try)
 VALUES(?,?,?,?,?,UNIX_TIMESTAMP() DIV 60,IF(? IS NULL,'discarded','queued'),UTC_TIMESTAMP(6),
 UTC_TIMESTAMP(6)+INTERVAL ? SECOND,IF(? IS NULL,NULL,UTC_TIMESTAMP(6)))`,
		id, user.id, user.epoch, recovery, destination, user.id, expires, user.id)
	var duplicate *mysql.MySQLError
	if errors.As(err, &duplicate) && duplicate.Number == 1062 {
		return "", ErrThrottled
	}
	if err != nil {
		return "", err
	}
	return idText, tx.Commit()
}

type securityMessage struct {
	id, destination []byte
	epoch           uint64
	purpose         string
	attempt         int
}

// Hold the row lock only while claiming the next message. A crashed replica
// leaves a short lease. A late sender cannot overwrite another attempt.
func (s *Service) claimMail(ctx context.Context) (*securityMessage, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var m securityMessage
	err = tx.QueryRowContext(ctx, `SELECT id,destination_digest,auth_epoch,purpose,attempts
 FROM customer_security_mail WHERE state='queued' AND next_try<=UTC_TIMESTAMP(6)
 ORDER BY next_try,id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&m.id, &m.destination, &m.epoch, &m.purpose, &m.attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.attempt++
	_, err = tx.ExecContext(ctx, `UPDATE customer_security_mail SET attempts=?,next_try=UTC_TIMESTAMP(6)+INTERVAL 30 SECOND
 WHERE id=?`, m.attempt, m.id)
	if err != nil {
		return nil, err
	}
	return &m, tx.Commit()
}

func (s *Service) deliverNextMail(ctx context.Context) (bool, error) {
	if len(s.key) < 32 || s.send == nil {
		return false, errConfig
	}
	m, err := s.claimMail(ctx)
	if err != nil || m == nil {
		return false, err
	}
	var email string
	var epoch uint64
	var proof []byte
	err = s.db.QueryRowContext(ctx, `SELECT i.email_key,i.auth_epoch,a.proof_digest
 FROM customer_security_mail m JOIN identities i ON i.id=m.identity_id AND i.audience='customer' AND i.state='active'
 LEFT JOIN auth_challenges a ON a.id=m.id AND a.identity_id=i.id AND a.purpose='recover'
 AND a.attempts<? AND a.consumed_at IS NULL AND a.expires_at>UTC_TIMESTAMP(6)
 WHERE m.id=? AND m.attempts=? AND m.state='queued' AND m.expires_at>UTC_TIMESTAMP(6)`,
		maxAttempts, m.id, m.attempt).Scan(&email, &epoch, &proof)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return true, err
	}
	valid := err == nil && hmac.Equal(m.destination, s.mac("destination", email))
	code := ""
	if valid && m.purpose == recovery {
		id := hex.EncodeToString(m.id)
		code = s.recoveryCode(id, email, epoch)
		valid = epoch == m.epoch && hmac.Equal(proof, s.proof(recovery, email, id, code, epoch))
	}
	state := "discarded"
	if valid {
		state = "sent"
		if err = s.send(ctx, email, m.purpose, code); err != nil {
			if m.attempt < 5 {
				return true, errors.New("account email delivery deferred")
			}
			state = "failed"
		}
	}
	_, err = s.db.ExecContext(ctx, `UPDATE customer_security_mail SET state=?,next_try=NULL,
 delivered_at=IF(?='sent',UTC_TIMESTAMP(6),NULL) WHERE id=? AND attempts=? AND state='queued'`,
		state, state, m.id, m.attempt)
	return true, err
}

func (s *Service) RunSecurityMail(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
		found, err := s.deliverNextMail(call)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			log.Printf("Account email processing delayed (%T)", err)
			timer.Reset(time.Second)
		case found:
			timer.Reset(0)
		default:
			timer.Reset(500 * time.Millisecond)
		}
	}
}
