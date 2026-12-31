package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type Refund struct {
	ID          string `json:"id"`
	PaymentID   string `json:"payment_id"`
	OrderID     string `json:"order_id"`
	AmountMinor string `json:"amount_minor"`
	Currency    string `json:"currency"`
	Reason      string `json:"reason"`
	State       string `json:"state"`
	ChannelRef  string `json:"channel_ref,omitempty"`
	CreatedAt   string `json:"created_at"`
}

func authorizeFinanceStaff(ctx context.Context, tx *sql.Tx, actor string) error {
	if !validID(actor) {
		return ErrDenied
	}
	var ok int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id AND i.audience=r.audience
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='finance'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND i.state='active'
 AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))`, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

func (s *Service) RequestRefund(ctx context.Context, userID, orgID, orderID, key string, amount int64, reason string) (Refund, error) {
	if !validKey(key) || !validID(orderID) || amount <= 0 || !validRefundReason(reason) {
		return Refund{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return Refund{}, err
	}
	defer tx.Rollback()
	scope := mustHexStrict(orgID)
	refund, err := s.createRefundTx(ctx, tx, userID, scope, key, orderID, "", amount, reason, true)
	if err != nil {
		return Refund{}, err
	}
	if err = tx.Commit(); err != nil {
		return Refund{}, err
	}
	return refund, nil
}

func (s *Service) AdminCreateRefund(ctx context.Context, actor, key, paymentID string, amount int64, reason string) (Refund, error) {
	if !validID(actor) || !validKey(key) || !validID(paymentID) || amount <= 0 || !validRefundReason(reason) {
		return Refund{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Refund{}, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor); err != nil {
		return Refund{}, err
	}
	var orderID string
	if err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(order_id)) FROM payments WHERE id=UNHEX(?) FOR UPDATE`, paymentID).Scan(&orderID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Refund{}, ErrNotFound
		}
		return Refund{}, err
	}
	refund, err := s.createRefundTx(ctx, tx, actor, mustHexStrict(paymentID), key, orderID, paymentID, amount, reason, false)
	if err != nil {
		return Refund{}, err
	}
	if err = tx.Commit(); err != nil {
		return Refund{}, err
	}
	return refund, nil
}

func validRefundReason(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && len(value) <= 253 && !strings.ContainsAny(value, "\x00\r\n")
}

func (s *Service) createRefundTx(ctx context.Context, tx *sql.Tx, actor string, scope []byte, key, orderID, paymentID string,
	amount int64, reason string, ownedOrder bool) (Refund, error) {
	requestDigest := sha256.Sum256([]byte("refund.request\x00" + orderID + "\x00" + strconv.FormatInt(amount, 10) + "\x00" + reason))
	var stored, resultRef []byte
	err := tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='refund.request' AND client_key=? FOR UPDATE`,
		actor, scope, []byte(key)).Scan(&stored, &resultRef)
	if err == nil {
		if !bytes.Equal(stored, requestDigest[:]) || len(resultRef) != 16 {
			return Refund{}, ErrConflict
		}
		return loadRefundTx(ctx, tx, hex.EncodeToString(resultRef))
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Refund{}, err
	}
	query := `SELECT LOWER(HEX(o.id)),o.org_id,p.id,p.amount_minor,p.currency,o.state,p.state
 FROM orders o JOIN payments p ON p.order_id=o.id AND p.currency=o.currency
 AND p.state IN ('booked','partial_refund') WHERE o.id=UNHEX(?)`
	args := []any{orderID}
	if ownedOrder {
		query += " AND o.org_id=?"
		args = append(args, scope)
	} else if paymentID != "" {
		query += " AND p.id=UNHEX(?)"
		args = append(args, paymentID)
	}
	query += " ORDER BY p.id LIMIT 1 FOR UPDATE"
	var refund Refund
	var org, payment []byte
	var paymentAmount uint64
	var paymentState, orderState string
	err = tx.QueryRowContext(ctx, query, args...).Scan(&refund.OrderID, &org, &payment, &paymentAmount,
		&refund.Currency, &orderState, &paymentState)
	if errors.Is(err, sql.ErrNoRows) {
		return Refund{}, fmt.Errorf("find refundable payment: %w", ErrNotFound)
	}
	if err != nil {
		return Refund{}, err
	}
	if paymentState != "booked" && paymentState != "partial_refund" || refund.Currency != "CNY" {
		return Refund{}, ErrConflict
	}
	if amount <= 0 || uint64(amount) > paymentAmount {
		return Refund{}, ErrInvalid
	}
	var reserved uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_minor),0) FROM refunds
 WHERE payment_id=? AND state IN ('requested','approved','submitted','review','settled')`, payment).Scan(&reserved); err != nil {
		return Refund{}, err
	}
	if reserved > paymentAmount || uint64(amount) > paymentAmount-reserved {
		return Refund{}, ErrConflict
	}
	refund.ID, refund.PaymentID = newID(), hex.EncodeToString(payment)
	refund.AmountMinor, refund.Reason, refund.State = strconv.FormatInt(amount, 10), reason, "requested"
	requestKey := sha256.Sum256([]byte("refund/" + actor + "/" + key))
	if orderState != "completed" && orderState != "partial_refund" {
		return Refund{}, ErrConflict
	}
	if !lifecycle.Allowed("refunds", "", "requested") {
		return Refund{}, ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO refunds
 (id,payment_id,request_key,amount_minor,reason,state,created_at)
 VALUES(UNHEX(?),?,?,?,?,'requested',UTC_TIMESTAMP(6))`, refund.ID, payment, requestKey[:], amount, reason)
	if err != nil {
		if strings.Contains(err.Error(), "1062") {
			return Refund{}, ErrConflict
		}
		return Refund{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'refund.request',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), actor, scope, []byte(key), requestDigest[:], mustHexStrict(refund.ID)); err != nil {
		return Refund{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),?,?,?,?,?,?,UTC_TIMESTAMP(6))`, newID(), org, actor, "refund.requested",
		mustHexStrict(refund.ID), mustHexStrict(auditRequestID(ctx)), requestDigest[:]); err != nil {
		return Refund{}, err
	}
	return loadRefundTx(ctx, tx, refund.ID)
}

func mustHexStrict(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

func loadRefundTx(ctx context.Context, tx *sql.Tx, refundID string) (Refund, error) {
	var refund Refund
	var amount uint64
	var channelRef []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(r.id)),LOWER(HEX(r.payment_id)),LOWER(HEX(p.order_id)),
 r.amount_minor,p.currency,r.reason,r.state,COALESCE(r.channel_ref,X''),
 DATE_FORMAT(r.created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM refunds r JOIN payments p ON p.id=r.payment_id WHERE r.id=UNHEX(?)`, refundID).Scan(
		&refund.ID, &refund.PaymentID, &refund.OrderID, &amount, &refund.Currency, &refund.Reason,
		&refund.State, &channelRef, &refund.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Refund{}, fmt.Errorf("load refund: %w", ErrNotFound)
	}
	if err != nil {
		return Refund{}, err
	}
	refund.AmountMinor = strconv.FormatUint(amount, 10)
	refund.ChannelRef = string(channelRef)
	return refund, nil
}

func (s *Service) ReviewRefund(ctx context.Context, actor, key, refundID, decision, reason string) (Refund, error) {
	if !validID(actor) || !validKey(key) || !validID(refundID) || decision != "approve" && decision != "reject" || !validRefundReason(reason) {
		return Refund{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Refund{}, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor); err != nil {
		return Refund{}, err
	}
	scope := mustHexStrict(refundID)
	requestDigest := sha256.Sum256([]byte("refund.review\x00" + decision + "\x00" + reason))
	var stored, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='refund.review' AND client_key=? FOR UPDATE`,
		actor, scope, []byte(key)).Scan(&stored, &resultRef)
	if err == nil {
		if !bytes.Equal(stored, requestDigest[:]) {
			return Refund{}, ErrConflict
		}
		return loadRefundTx(ctx, tx, refundID)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Refund{}, err
	}
	var state string
	if err = tx.QueryRowContext(ctx, "SELECT state FROM refunds WHERE id=UNHEX(?) FOR UPDATE", refundID).Scan(&state); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Refund{}, ErrNotFound
		}
		return Refund{}, err
	}
	if state != "requested" {
		return Refund{}, ErrConflict
	}
	next := "approved"
	if decision == "reject" {
		next = "rejected"
	}
	if !lifecycle.Allowed("refunds", state, next) {
		return Refund{}, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "UPDATE refunds SET state=? WHERE id=UNHEX(?) AND state=?", next, refundID, state); err != nil {
		return Refund{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'refund.review',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), actor, scope, []byte(key), requestDigest[:], scope); err != nil {
		return Refund{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 SELECT UNHEX(?),o.org_id,?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6) FROM refunds r JOIN payments p ON p.id=r.payment_id
 JOIN orders o ON o.id=p.order_id WHERE r.id=UNHEX(?)`, newID(), actor, "refund."+decision, refundID,
		auditRequestID(ctx), requestDigest[:], refundID); err != nil {
		return Refund{}, err
	}
	refund, err := loadRefundTx(ctx, tx, refundID)
	if err != nil {
		return Refund{}, err
	}
	if err = tx.Commit(); err != nil {
		return Refund{}, err
	}
	return refund, nil
}

type refundSubmission struct {
	refundID                  string
	payment, order, org       []byte
	amount                    int64
	channelMethod, signingRef string
	paymentTransaction        string
	paymentState, orderState  string
	refundState               string
}

func (s *Service) SubmitRefund(ctx context.Context, actor, refundID, key string) (Refund, error) {
	if !validID(actor) || !validID(refundID) || !validKey(key) {
		return Refund{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Refund{}, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor); err != nil {
		tx.Rollback()
		return Refund{}, err
	}
	var submission refundSubmission
	var existing string
	var safeRetry, paymentMatches bool
	var amount uint64
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(r.id)),r.amount_minor,r.payment_id,
 p.order_id,o.org_id,r.state,p.state,o.state,p.transaction_id,c.method,CAST(c.signing_ref AS CHAR),
 COALESCE(r.channel_ref,''),COALESCE(r.submitted_at>UTC_TIMESTAMP(6)-INTERVAL 23 HOUR AND r.submitted_at<=UTC_TIMESTAMP(6),FALSE),
 p.currency='CNY' AND p.currency=o.currency AND p.amount_minor=o.amount_minor AND r.amount_minor<=p.amount_minor
 FROM refunds r JOIN payments p ON p.id=r.payment_id JOIN orders o ON o.id=p.order_id
 JOIN payment_channels c ON c.id=p.merchant_id WHERE r.id=UNHEX(?) FOR UPDATE`, refundID).Scan(
		&refundID, &amount, &submission.payment, &submission.order, &submission.org, &submission.refundState,
		&submission.paymentState, &submission.orderState, &submission.paymentTransaction,
		&submission.channelMethod, &submission.signingRef, &existing, &safeRetry, &paymentMatches)
	if errors.Is(err, sql.ErrNoRows) {
		tx.Rollback()
		return Refund{}, ErrNotFound
	}
	if err != nil {
		tx.Rollback()
		return Refund{}, err
	}
	if submission.refundState == "settled" {
		return loadRefundTx(ctx, tx, refundID)
	}
	if !paymentMatches || amount == 0 || amount > math.MaxInt64 {
		return Refund{}, ErrConflict
	}
	submission.refundID, submission.amount = refundID, int64(amount)
	eligible := (submission.orderState == "completed" || submission.orderState == "partial_refund") &&
		(submission.paymentState == "booked" || submission.paymentState == "partial_refund")
	recoverUnknown := submission.refundState == "submitted" && existing == ""
	var provider *stripeProvider
	switch submission.channelMethod {
	case "stripe":
		provider, err = loadStripeProvider(submission.signingRef)
		if err != nil {
			return Refund{}, err
		}
		defer clear(provider.secretKey)
		defer clear(provider.webhookSecret)
	case "sandbox":
	default:
		return Refund{}, ErrNotFound
	}
	switch submission.refundState {
	case "approved":
		if !eligible || !lifecycle.Allowed("refunds", "approved", "submitted") {
			return Refund{}, ErrConflict
		}
		// Lock the original contracts in the same transaction as the refund.
		// A concurrent renewal either commits first (and blocks submission)
		// or sees the submitted refund while placing its order.
		if err := lockRefundContracts(ctx, tx, submission.order); err != nil {
			return Refund{}, err
		}
		// A pre-migration renewal has no exact term to reverse. Do not send
		// money to the provider before an operator has reconciled that term.
		var missingTerm bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM order_items i
 LEFT JOIN contract_changes cc ON cc.item_id=i.id WHERE i.order_id=? AND i.action_key='renew'
 AND COALESCE(cc.extended_microseconds,0)=0)`, submission.order).Scan(&missingTerm); err != nil {
			return Refund{}, err
		}
		if missingTerm {
			return Refund{}, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, "UPDATE refunds SET state='submitted',submitted_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?) AND state='approved'", refundID); err != nil {
			tx.Rollback()
			return Refund{}, err
		}
	case "submitted":
		// Unknown outcomes are looked up by the original metadata below.
	case "review":
		if existing == "" {
			return Refund{}, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, "UPDATE refunds SET state='submitted' WHERE id=UNHEX(?) AND state='review'", refundID); err != nil {
			tx.Rollback()
			return Refund{}, err
		}
	default:
		tx.Rollback()
		return Refund{}, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return Refund{}, err
	}
	var channelRef, status string
	switch submission.channelMethod {
	case "sandbox":
		channelRef, status = "sandbox-refund-"+refundID, "succeeded"
	case "stripe":
		if recoverUnknown {
			existing, err = provider.lookupRefund(ctx, submission.paymentTransaction, refundID)
			if err != nil {
				return Refund{}, err
			}
			// Never POST a historical, unfulfilled order or retry past the
			// provider's idempotency window, even after an empty lookup.
			if existing == "" && (!eligible || !safeRetry) {
				return Refund{}, ErrConflict
			}
		}
		providerRefund, err := provider.resolveRefund(ctx, submission.paymentTransaction, submission.amount, refundID, existing)
		if err != nil {
			return Refund{}, err
		}
		channelRef, status = providerRefund.ID, providerRefund.Status
	default:
		return Refund{}, ErrNotFound
	}
	// Persist the verified provider identity separately. A local settlement
	// rollback must never cause the next request to issue a new provider POST.
	if _, err = s.db.ExecContext(ctx, `UPDATE refunds SET channel_ref=?
 WHERE id=UNHEX(?) AND state='submitted' AND COALESCE(OCTET_LENGTH(channel_ref),0)=0`, channelRef, refundID); err != nil {
		return Refund{}, err
	}
	return s.finishRefundSubmission(ctx, actor, submission, channelRef, status)
}

func lockRefundContracts(ctx context.Context, tx *sql.Tx, order []byte) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM (
 SELECT c.id FROM order_items i JOIN contracts c ON c.original_item=i.id WHERE i.order_id=?
 UNION
 SELECT cc.contract_id AS id FROM order_items i JOIN contract_changes cc ON cc.item_id=i.id WHERE i.order_id=?
) touched ORDER BY id FOR UPDATE`, order, order)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var open bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM (
 SELECT c.id FROM order_items i JOIN contracts c ON c.original_item=i.id WHERE i.order_id=?
 UNION
 SELECT cc.contract_id AS id FROM order_items i JOIN contract_changes cc ON cc.item_id=i.id WHERE i.order_id=?
) touched
 JOIN contract_changes cc ON cc.contract_id=touched.id JOIN order_items ri ON ri.id=cc.item_id
 JOIN orders o ON o.id=ri.order_id WHERE o.state IN ('pending','paid','fulfilling'))`, order, order).Scan(&open); err != nil {
		return err
	}
	if open {
		return ErrConflict
	}
	return nil
}

func (s *Service) finishRefundSubmission(ctx context.Context, actor string, submission refundSubmission, channelRef, status string) (Refund, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Refund{}, err
	}
	defer tx.Rollback()
	// A legacy request may already have refunded an unfulfilled payment.
	// Take the same outbox lock as FulfillNext before touching financial rows.
	if submission.orderState == "paid" && status == "succeeded" {
		var event []byte
		err = tx.QueryRowContext(ctx, `SELECT event_id FROM event_outbox
 WHERE destination='fulfillment' AND aggregate_id=? AND seq=1 AND event_type='order.paid' AND payload_ref=? FOR UPDATE`,
			submission.order, hex.EncodeToString(submission.payment)).Scan(&event)
		if errors.Is(err, sql.ErrNoRows) {
			return Refund{}, ErrConflict
		}
		if err != nil {
			return Refund{}, err
		}
	}
	var state, saved string
	if err = tx.QueryRowContext(ctx, "SELECT state,COALESCE(channel_ref,'') FROM refunds WHERE id=UNHEX(?) FOR UPDATE", submission.refundID).Scan(&state, &saved); err != nil {
		return Refund{}, err
	}
	if saved != channelRef || saved == "" {
		return Refund{}, ErrConflict
	}
	if state == "settled" {
		return loadRefundTx(ctx, tx, submission.refundID)
	}
	if state != "submitted" {
		return Refund{}, ErrConflict
	}
	if status != "succeeded" {
		if !lifecycle.Allowed("refunds", "submitted", "review") {
			return Refund{}, ErrConflict
		}
		nextState := "review"
		if status == "failed" || status == "canceled" {
			if !lifecycle.Allowed("refunds", "review", "failed") {
				return Refund{}, ErrConflict
			}
			nextState = "failed"
		}
		if _, err = tx.ExecContext(ctx, "UPDATE refunds SET state=?,channel_ref=? WHERE id=UNHEX(?) AND state='submitted'", nextState, []byte(channelRef), submission.refundID); err != nil {
			return Refund{}, err
		}
		refund, err := loadRefundTx(ctx, tx, submission.refundID)
		if err != nil {
			return Refund{}, err
		}
		if err = tx.Commit(); err != nil {
			return Refund{}, err
		}
		return refund, nil
	}
	if err = settleRefundTx(ctx, tx, submission, channelRef, actor); err != nil {
		return Refund{}, err
	}
	refund, err := loadRefundTx(ctx, tx, submission.refundID)
	if err != nil {
		return Refund{}, err
	}
	if err = tx.Commit(); err != nil {
		return Refund{}, err
	}
	return refund, nil
}

func settleRefundTx(ctx context.Context, tx *sql.Tx, submission refundSubmission, channelRef, actor string) error {
	if !lifecycle.Allowed("refunds", "submitted", "settled") {
		return ErrConflict
	}
	if _, err := tx.ExecContext(ctx, "UPDATE refunds SET state='settled',channel_ref=? WHERE id=UNHEX(?) AND state='submitted'",
		[]byte(channelRef), submission.refundID); err != nil {
		return err
	}
	var paymentAmount uint64
	var paymentState, currency, orderID string
	var org []byte
	err := tx.QueryRowContext(ctx, `SELECT p.amount_minor,p.state,LOWER(HEX(o.id)),o.org_id,p.currency
 FROM payments p JOIN orders o ON o.id=p.order_id WHERE p.id=? FOR UPDATE`, submission.payment).Scan(
		&paymentAmount, &paymentState, &orderID, &org, &currency)
	if err != nil {
		return err
	}
	var total uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(amount_minor),0) FROM refunds
 WHERE payment_id=? AND state='settled'`, submission.payment).Scan(&total); err != nil {
		return err
	}
	if total > paymentAmount {
		return ErrConflict
	}
	nextPayment := "partial_refund"
	if total == paymentAmount {
		nextPayment = "refunded"
	}
	if nextPayment != paymentState {
		if !lifecycle.Allowed("payments", paymentState, nextPayment) {
			return ErrConflict
		}
		if _, err = tx.ExecContext(ctx, "UPDATE payments SET state=? WHERE id=? AND state=?", nextPayment, submission.payment, paymentState); err != nil {
			return err
		}
	}
	var currentOrder string
	if err = tx.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=? FOR UPDATE", submission.order).Scan(&currentOrder); err != nil {
		return err
	}
	if currentOrder == "paid" {
		// Only a verified full reversal cancels delivery. A partial refund
		// before fulfillment requires a finance decision on the remaining sum.
		if submission.orderState != "paid" || total != paymentAmount {
			return ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE event_outbox SET delivered_at=UTC_TIMESTAMP(6),claimed_by=NULL,claim_until=NULL
 WHERE destination='fulfillment' AND aggregate_id=? AND seq=1 AND event_type='order.paid' AND payload_ref=? AND delivered_at IS NULL`,
			submission.order, hex.EncodeToString(submission.payment))
		if err != nil {
			return err
		}
		if changed, err := result.RowsAffected(); err != nil {
			return err
		} else if changed != 1 {
			return ErrConflict
		}
	}
	if currentOrder == "completed" || currentOrder == "partial_refund" || currentOrder == "paid" {
		if !lifecycle.Allowed("orders", currentOrder, "refunding") {
			return ErrConflict
		}
		if _, err = tx.ExecContext(ctx, "UPDATE orders SET state='refunding' WHERE id=UNHEX(?) AND state=?", orderID, currentOrder); err != nil {
			return err
		}
		currentOrder = "refunding"
	}
	nextOrder := "partial_refund"
	if total == paymentAmount {
		nextOrder = "refunded"
	}
	if currentOrder != "refunding" || !lifecycle.Allowed("orders", "refunding", nextOrder) {
		return ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "UPDATE orders SET state=? WHERE id=UNHEX(?) AND state='refunding'", nextOrder, orderID); err != nil {
		return err
	}
	clearing := submission.channelMethod + "_clearing"
	if submission.channelMethod == "" {
		clearing = "sandbox_clearing"
	}
	var accounts [2]string
	for index, key := range []string{clearing, "deferred_revenue"} {
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM ledger_accounts
 WHERE org_id=? AND currency=? AND account_key=? FOR UPDATE`, org, currency, key).Scan(&accounts[index])
		if err != nil {
			return err
		}
	}
	entryID := newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO journal_entries(id,org_id,reason,source_key,currency,posted_at)
 VALUES(UNHEX(?),?,'refund.settled',?,?,UTC_TIMESTAMP(6))`, entryID, org, []byte(submission.refundID), currency); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO postings(entry_id,line_no,account_id,amount_minor,org_id,currency)
 VALUES(UNHEX(?),1,UNHEX(?),?,?,?),(UNHEX(?),2,UNHEX(?),?,?,?)`, entryID, accounts[1], submission.amount, org, currency,
		entryID, accounts[0], -submission.amount, org, currency); err != nil {
		return err
	}
	if total == paymentAmount {
		// A calendar month cannot be inverted by subtracting a month on
		// short months. Remove only the time this purchase actually granted.
		if _, err = tx.ExecContext(ctx, `UPDATE contracts c JOIN contract_changes cc ON cc.contract_id=c.id
 JOIN order_items i ON i.id=cc.item_id
 SET c.valid_until=DATE_SUB(c.valid_until,INTERVAL cc.extended_microseconds MICROSECOND)
 WHERE i.order_id=UNHEX(?) AND i.action_key='renew' AND cc.extended_microseconds>0 AND c.state IN ('active','suspended')`, orderID); err != nil {
			return err
		}
		// Do not automatically re-bill a term that was just refunded.
		if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates rm JOIN contracts c ON c.id=rm.contract_id
 JOIN order_items i ON i.id=c.original_item SET rm.revoked_at=UTC_TIMESTAMP(6)
 WHERE i.order_id=UNHEX(?) AND rm.revoked_at IS NULL`, orderID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates rm JOIN contract_changes cc ON cc.contract_id=rm.contract_id
 JOIN order_items i ON i.id=cc.item_id SET rm.revoked_at=UTC_TIMESTAMP(6)
 WHERE i.order_id=UNHEX(?) AND i.action_key='renew' AND rm.revoked_at IS NULL`, orderID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE entitlements e JOIN contracts c ON c.id=e.contract_id
 JOIN order_items i ON i.id=c.original_item SET e.state='revoked',e.revision=e.revision+1
 WHERE i.order_id=UNHEX(?) AND e.state IN ('active','suspended')`, orderID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE contracts c JOIN order_items i ON i.id=c.original_item
 SET c.state='cancelled' WHERE i.order_id=UNHEX(?) AND c.state IN ('active','suspended')`, orderID); err != nil {
			return err
		}
		if err := syncProxyTerms(ctx, tx, orderID); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),?,?,'refund.settled',UNHEX(?),UNHEX(?),UNHEX(SHA2(?,256)),UTC_TIMESTAMP(6))`,
		newID(), org, actor, submission.refundID, auditRequestID(ctx), channelRef)
	return err
}

func (s *Service) RefundsPage(ctx context.Context, userID, orgID, after string, limit int) ([]Refund, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(r.id)),LOWER(HEX(r.payment_id)),LOWER(HEX(p.order_id)),
 r.amount_minor,p.currency,r.reason,r.state,COALESCE(r.channel_ref,X''),
 DATE_FORMAT(r.created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM refunds r JOIN payments p ON p.id=r.payment_id JOIN orders o ON o.id=p.order_id
 WHERE o.org_id=UNHEX(?) AND (?='' OR r.id>UNHEX(?)) ORDER BY r.id LIMIT ?`, orgID, after, after, limit+1)
	return collectRefunds(rows, err)
}

func (s *Service) AdminRefundsPage(ctx context.Context, actor, after string, limit int) ([]Refund, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(r.id)),LOWER(HEX(r.payment_id)),LOWER(HEX(p.order_id)),
 r.amount_minor,p.currency,r.reason,r.state,COALESCE(r.channel_ref,X''),
 DATE_FORMAT(r.created_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM refunds r JOIN payments p ON p.id=r.payment_id WHERE ?='' OR r.id>UNHEX(?) ORDER BY r.id LIMIT ?`,
		after, after, limit+1)
	return collectRefunds(rows, err)
}

func collectRefunds(rows *sql.Rows, err error) ([]Refund, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Refund, 0)
	for rows.Next() {
		var refund Refund
		var amount uint64
		var channelRef []byte
		if err := rows.Scan(&refund.ID, &refund.PaymentID, &refund.OrderID, &amount, &refund.Currency,
			&refund.Reason, &refund.State, &channelRef, &refund.CreatedAt); err != nil {
			return nil, err
		}
		refund.AmountMinor, refund.ChannelRef = strconv.FormatUint(amount, 10), string(channelRef)
		out = append(out, refund)
	}
	return out, rows.Err()
}
