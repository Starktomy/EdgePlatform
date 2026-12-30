package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"
	"github.com/go-sql-driver/mysql"
)

// BookSandbox accepts only authenticated local simulation events. The caller
// authenticates the sender before invoking this method. Client redirects never
// establish a payment fact.
func (s *Service) BookSandbox(ctx context.Context, event PaymentEvent) (string, error) {
	return s.bookProviderPayment(ctx, event, "sandbox")
}

// bookProviderPayment is called only after the channel adapter has verified a
// provider signature and mapped the provider event into the canonical payload.
func (s *Service) bookProviderPayment(ctx context.Context, event PaymentEvent, expectedMethod string) (string, error) {
	if event.Failure != "" || expectedMethod != "sandbox" && expectedMethod != "stripe" {
		return "", ErrInvalid
	}
	if !validID(event.MethodID) || !validID(event.AttemptID) || !validID(event.OrderID) ||
		event.Currency != "CNY" {
		return "", ErrInvalid
	}
	if expectedMethod == "sandbox" && (!validID(event.EventID) || !validID(event.TransactionID)) ||
		expectedMethod == "stripe" && (!validExternalRef(event.EventID) || !validExternalRef(event.TransactionID)) {
		return "", ErrInvalid
	}
	amount, err := paymentAmount(event.AmountMinor)
	if err != nil {
		return "", err
	}
	// An InnoDB rollback of a conflicting insert can deadlock the remaining
	// waiters on that same unique key. Retry only a confirmed deadlock victim,
	// never an ambiguous commit or an application-level conflict.
	for retry := 0; ; retry++ {
		id, err := s.bookProviderPaymentOnce(ctx, event, expectedMethod, amount)
		var dbErr *mysql.MySQLError
		if retry >= 4 || !errors.As(err, &dbErr) || dbErr.Number != 1213 {
			return id, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(5 * time.Millisecond << retry):
		}
	}
}

func validExternalRef(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x21 || character > 0x7e {
			return false
		}
	}
	return true
}

func (s *Service) bookProviderPaymentOnce(ctx context.Context, event PaymentEvent, expectedMethod string, amount int64) (string, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var orgID, orderState string
	a := Attempt{ID: event.AttemptID, MethodID: event.MethodID, OrderID: event.OrderID}
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(org_id)),state,amount_minor,currency
 FROM orders WHERE id=UNHEX(?) FOR UPDATE`, a.OrderID).Scan(&orgID, &orderState, &a.AmountMinor, &a.Currency)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if a.AmountMinor != event.AmountMinor || a.Currency != event.Currency {
		return "", ErrConflict
	}
	channel, err := loadPaymentChannel(ctx, tx, a.MethodID)
	if err != nil {
		return "", err
	}
	if channel.method != expectedMethod {
		return "", ErrNotFound
	}
	a.Provider = channel.method
	expired, err := lockAttempt(ctx, tx, &a)
	if err != nil {
		return "", err
	}
	replay := a.State == "succeeded"
	if !replay && expired && a.Provider != "stripe" {
		return "", ErrExpired
	}
	if !replay && (a.State != "pending" || orderState != "pending") {
		return "", ErrConflict
	}
	if a.Provider == "stripe" {
		var ref string
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(provider_ref,'') FROM payment_attempts WHERE id=UNHEX(?)", a.ID).Scan(&ref); err != nil {
			return "", err
		}
		if ref != "" && ref != event.TransactionID {
			return "", ErrConflict
		}
		if !replay && ref == "" {
			if _, err := tx.ExecContext(ctx, "UPDATE payment_attempts SET provider_ref=? WHERE id=UNHEX(?)", event.TransactionID, a.ID); err != nil {
				return "", err
			}
		}
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	if err := acceptEvent(ctx, tx, event, digest[:]); err != nil {
		return "", err
	}
	id, err := verifyTransaction(ctx, tx, event, replay)
	if err != nil {
		return "", err
	}
	if !replay {
		if _, _, err := checkPurchasedItems(ctx, tx, a.OrderID); err != nil {
			return "", err
		}
		if err := settle(ctx, tx, a, orgID, id, amount, digest[:]); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return id, nil
}

// A payment_failed notification describes one try, not a terminal intent.
// Record it for deduplication and leave collection to a later receipt or the
// renewal worker. Only a confirmed cancellation can end a pending attempt.
func (s *Service) recordStripeFailure(ctx context.Context, event PaymentEvent) error {
	if !validID(event.MethodID) || !validID(event.AttemptID) || !validID(event.OrderID) ||
		event.Currency != "CNY" || !validExternalRef(event.EventID) || !stripeResourceID(event.TransactionID, "pi_") ||
		(event.Failure != "payment_intent.payment_failed" && event.Failure != "payment_intent.canceled") {
		return ErrInvalid
	}
	if _, err := paymentAmount(event.AmountMinor); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var orderState string
	var mandateID sql.NullString
	a := Attempt{ID: event.AttemptID, MethodID: event.MethodID, OrderID: event.OrderID, Provider: "stripe"}
	err = tx.QueryRowContext(ctx, `SELECT state,LOWER(HEX(renewal_mandate_id)),amount_minor,currency
 FROM orders WHERE id=UNHEX(?) FOR UPDATE`, event.OrderID).Scan(&orderState, &mandateID, &a.AmountMinor, &a.Currency)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if a.AmountMinor != event.AmountMinor || a.Currency != event.Currency {
		return ErrConflict
	}
	channel, err := loadPaymentChannel(ctx, tx, event.MethodID)
	if err != nil {
		return err
	}
	if channel.method != a.Provider {
		return ErrNotFound
	}
	if _, err := lockAttempt(ctx, tx, &a); err != nil {
		return err
	}
	var ref string
	var dispatched bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(provider_ref,''),dispatch_started_at IS NOT NULL
 FROM payment_attempts WHERE id=UNHEX(?)`, a.ID).Scan(&ref, &dispatched); err != nil {
		return err
	}
	if ref != "" && ref != event.TransactionID || mandateID.Valid && ref == "" && !dispatched {
		return ErrConflict
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if err := acceptEvent(ctx, tx, event, digest[:]); err != nil {
		return err
	}
	if a.State != "pending" || orderState != "pending" {
		return tx.Commit()
	}
	// Save the intent even if its original POST response was lost. Future
	// renewal checks must retrieve that intent instead of creating another.
	if ref == "" {
		if _, err := tx.ExecContext(ctx, "UPDATE payment_attempts SET provider_ref=? WHERE id=UNHEX(?)", event.TransactionID, a.ID); err != nil {
			return err
		}
	}
	if event.Failure == "payment_intent.canceled" {
		if !lifecycle.Allowed("payment_attempts", "pending", "failed") {
			return ErrConflict
		}
		if err := renewalTransition(tx.ExecContext(ctx, "UPDATE payment_attempts SET state='failed' WHERE id=UNHEX(?) AND state='pending'", a.ID)); err != nil {
			return err
		}
		if mandateID.Valid {
			if err := cancelRenewalOrder(ctx, tx, a.OrderID, mandateID.String); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// The unique index serializes a reused event ID across orders. A delivered
// event must match the full original payload, including the transaction ID.
func acceptEvent(ctx context.Context, tx *sql.Tx, event PaymentEvent, digest []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO payment_events(merchant_id,event_id,digest,accepted_at)
 VALUES(UNHEX(?),?,?,UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE event_id=event_id`, event.MethodID, event.EventID, digest)
	if err != nil {
		return err
	}
	var stored []byte
	err = tx.QueryRowContext(ctx, `SELECT digest FROM payment_events WHERE merchant_id=UNHEX(?) AND event_id=? FOR UPDATE`,
		event.MethodID, event.EventID).Scan(&stored)
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, digest) {
		return ErrConflict
	}
	return nil
}

// A merchant transaction can only belong to one order. Replays may use a new
// event ID and arrive after fulfillment or expiry of the original attempt.
func verifyTransaction(ctx context.Context, tx *sql.Tx, event PaymentEvent, replay bool) (string, error) {
	var candidate string
	if !replay {
		if !lifecycle.Allowed("payments", "", "verified") {
			return "", ErrConflict
		}
		candidate = newID()
		_, err := tx.ExecContext(ctx, `INSERT INTO payments(id,order_id,merchant_id,transaction_id,amount_minor,currency,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,'verified') ON DUPLICATE KEY UPDATE id=id`,
			candidate, event.OrderID, event.MethodID, event.TransactionID, event.AmountMinor, event.Currency)
		if err != nil {
			return "", err
		}
	}
	var id, state, orderID, amount, currency string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),state,LOWER(HEX(order_id)),amount_minor,currency
 FROM payments WHERE merchant_id=UNHEX(?) AND transaction_id=? FOR UPDATE`, event.MethodID, event.TransactionID).Scan(&id, &state, &orderID, &amount, &currency)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	if orderID != event.OrderID || amount != event.AmountMinor || currency != event.Currency {
		return "", ErrConflict
	}
	if replay {
		if state != "booked" && state != "partial_refund" && state != "refunded" {
			return "", ErrConflict
		}
	} else if id != candidate || state != "verified" {
		return "", ErrConflict
	}
	return id, nil
}

func settle(ctx context.Context, tx *sql.Tx, a Attempt, orgID, paymentID string, amount int64, digest []byte) error {
	if !lifecycle.Allowed("orders", "pending", "paid") ||
		!lifecycle.Allowed("payment_attempts", "pending", "succeeded") ||
		!lifecycle.Allowed("payments", "verified", "booked") {
		return ErrConflict
	}
	// Sandbox attempts expire locally. A verified Stripe charge can arrive later.
	result, err := tx.ExecContext(ctx, `UPDATE payment_attempts SET state='succeeded'
 WHERE id=UNHEX(?) AND state='pending' AND (expires_at>UTC_TIMESTAMP(6) OR ?='stripe')`, a.ID, a.Provider)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrExpired
	}
	if _, err := tx.ExecContext(ctx, "UPDATE orders SET state='paid' WHERE id=UNHEX(?) AND state='pending'", a.OrderID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE payments SET state='booked' WHERE id=UNHEX(?) AND state='verified'", paymentID); err != nil {
		return err
	}
	if err := postReceipt(ctx, tx, orgID, paymentID, a.Currency, amount, a.Provider); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'payment.booked',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), orgID, a.Provider+"/"+a.MethodID, paymentID, auditRequestID(ctx), digest)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO event_outbox(event_id,destination,aggregate_id,seq,event_type,payload_ref,due_at)
 VALUES(UNHEX(?),'fulfillment',UNHEX(?),1,'order.paid',?,UTC_TIMESTAMP(6))`, newID(), a.OrderID, paymentID)
	return err
}

// Debit the channel clearing account and credit deferred revenue. Always take
// account locks in the same order. No spendable wallet balance is touched.
func postReceipt(ctx context.Context, tx *sql.Tx, orgID, paymentID, currency string, amount int64, provider string) error {
	if amount <= 0 {
		return ErrInvalid
	}
	var accounts [2]string
	clearing := provider + "_clearing"
	if provider == "" {
		clearing = "sandbox_clearing"
	}
	for i, key := range []string{clearing, "deferred_revenue"} {
		_, err := tx.ExecContext(ctx, `INSERT INTO ledger_accounts(id,org_id,currency,account_key,revision)
 VALUES(UNHEX(?),UNHEX(?),?,?,1) ON DUPLICATE KEY UPDATE revision=revision+1`, newID(), orgID, currency, key)
		if err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM ledger_accounts
 WHERE org_id=UNHEX(?) AND currency=? AND account_key=? FOR UPDATE`, orgID, currency, key).Scan(&accounts[i])
		if err != nil {
			return err
		}
	}
	entry := newID()
	_, err := tx.ExecContext(ctx, `INSERT INTO journal_entries(id,org_id,reason,source_key,currency,posted_at)
 VALUES(UNHEX(?),UNHEX(?),'payment.booked',?,?,UTC_TIMESTAMP(6))`, entry, orgID, paymentID, currency)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO postings(entry_id,line_no,account_id,amount_minor,org_id,currency) VALUES
 (UNHEX(?),1,UNHEX(?),?,UNHEX(?),?),(UNHEX(?),2,UNHEX(?),?,UNHEX(?),?)`,
		entry, accounts[0], amount, orgID, currency, entry, accounts[1], -amount, orgID, currency)
	return err
}
