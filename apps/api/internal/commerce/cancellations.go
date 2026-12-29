package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/lifecycle"
)

func validCancellationReason(value string) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= 256 &&
		strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

// CancelOrder withdraws an unpaid customer order. A live or uncertain payment
// attempt prevents cancellation because the provider may still capture funds.
// Pending sandbox attempts are local simulations and can be failed atomically.
func (s *Service) CancelOrder(ctx context.Context, userID, orgID, key, orderID, reason string) (string, error) {
	if !validID(orderID) || !validKey(key) || !validCancellationReason(reason) {
		return "", ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	digest := sha256.Sum256([]byte("order.cancel\x00" + orderID + "\x00" + reason))
	var stored, result []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='order.cancel' AND client_key=? FOR UPDATE`,
		userID, orgID, key).Scan(&stored, &result)
	if err == nil {
		if !bytes.Equal(stored, digest[:]) || len(result) != 16 {
			return "", ErrConflict
		}
		return hex.EncodeToString(result), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}

	var state string
	var automatic, hasPayment bool
	err = tx.QueryRowContext(ctx, `SELECT state,renewal_mandate_id IS NOT NULL,
 EXISTS(SELECT 1 FROM payments p WHERE p.order_id=orders.id)
 FROM orders WHERE id=UNHEX(?) AND org_id=UNHEX(?) FOR UPDATE`, orderID, orgID).
		Scan(&state, &automatic, &hasPayment)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if state != "pending" || hasPayment {
		return "", ErrConflict
	}
	if automatic {
		return "", ErrPaymentPending
	}
	var uncertain, stripeActive, succeeded int64
	err = tx.QueryRowContext(ctx, `SELECT
 COALESCE(SUM(CASE WHEN a.state='unknown' THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN c.method='stripe' AND a.state IN ('created','pending') THEN 1 ELSE 0 END),0),
 COALESCE(SUM(CASE WHEN a.state='succeeded' THEN 1 ELSE 0 END),0)
 FROM payment_attempts a JOIN payment_channels c ON c.id=a.merchant_id WHERE a.order_id=UNHEX(?)`, orderID).
		Scan(&uncertain, &stripeActive, &succeeded)
	if err != nil {
		return "", err
	}
	if succeeded != 0 {
		return "", ErrConflict
	}
	if uncertain != 0 || stripeActive != 0 {
		return "", ErrPaymentPending
	}
	if !lifecycle.Allowed("orders", "pending", "cancelled") ||
		!lifecycle.Allowed("payment_attempts", "created", "failed") ||
		!lifecycle.Allowed("payment_attempts", "pending", "failed") {
		return "", ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `UPDATE payment_attempts SET state='failed'
 WHERE order_id=UNHEX(?) AND state IN ('created','pending')`, orderID); err != nil {
		return "", err
	}
	updated, err := tx.ExecContext(ctx, `UPDATE orders SET state='cancelled'
 WHERE id=UNHEX(?) AND org_id=UNHEX(?) AND state='pending' AND renewal_mandate_id IS NULL`, orderID, orgID)
	if err != nil {
		return "", err
	}
	if n, err := updated.RowsAffected(); err != nil || n != 1 {
		return "", ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'order.cancel',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		newID(), userID, orgID, key, digest[:], mustHexStrict(orderID)); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'order.cancelled',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), orgID, userID, orderID, auditRequestID(ctx), digest[:]); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return orderID, nil
}
