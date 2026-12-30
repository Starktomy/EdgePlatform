package identity

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

const smtpSetupTTL = 10 * time.Minute

// SMTPSetupCode is only called by the trusted local CLI. Bind the proof to
// the current account generation, the staff key and a dedicated purpose.
func (s *Service) SMTPSetupCode(ctx context.Context, email string) (string, error) {
	email, err := normalizeEmail(email)
	if err != nil || len(s.key) < 32 {
		return "", ErrInvalid
	}
	var user verified
	err = s.db.QueryRowContext(ctx, `SELECT id,auth_epoch FROM identities
 WHERE audience='staff' AND email_key=? AND state='active'`, email).Scan(&user.id, &user.epoch)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDenied
	}
	if err != nil {
		return "", err
	}
	if err = s.requireSuperadmin(ctx, user.id); err != nil {
		return "", err
	}
	return s.smtpSetupProof(user, email, time.Now().Add(smtpSetupTTL).Unix()), nil
}

func (s *Service) requireSuperadmin(ctx context.Context, id []byte) error {
	roles, err := s.roles(ctx, staff, id)
	if err != nil {
		return err
	}
	if !slices.Contains(roles, "superadmin") {
		return ErrDenied
	}
	return nil
}

func (s *Service) smtpSetupProof(user verified, email string, expires int64) string {
	until := strconv.FormatInt(expires, 10)
	mac := s.mac("smtp-setup/v1", hex.EncodeToString(user.id), email, strconv.FormatUint(user.epoch, 10), until)
	return until + "." + base64.RawURLEncoding.EncodeToString(mac)
}

// VerifySMTPSetup authorizes only the creation of the first relay. This proof
// cannot issue a staff session or be submitted to the email MFA endpoint.
func (s *Service) VerifySMTPSetup(ctx context.Context, email, password, proof string) (Principal, error) {
	until, _, ok := strings.Cut(proof, ".")
	expires, err := strconv.ParseInt(until, 10, 64)
	now := time.Now()
	if !ok || err != nil || expires <= now.Unix() || expires > now.Add(smtpSetupTTL).Unix() {
		return Principal{}, ErrDenied
	}
	check, err := s.checkPassword(ctx, staff, email, password)
	if err != nil {
		return Principal{}, err
	}
	if !hmac.Equal([]byte(proof), []byte(s.smtpSetupProof(check.verified, check.email, expires))) {
		return Principal{}, ErrDenied
	}
	if err = s.requireSuperadmin(ctx, check.id); err != nil {
		return Principal{}, err
	}
	return Principal{ID: hex.EncodeToString(check.id), Email: check.email}, nil
}
