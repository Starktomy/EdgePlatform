package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strconv"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type Method struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Attempt struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	OrderID     string `json:"order_id"`
	MethodID    string `json:"method_id"`
	AmountMinor string `json:"amount_minor"`
	Currency    string `json:"currency"`
}

type PaymentEvent struct {
	MethodID      string `json:"method_id"`
	AttemptID     string `json:"attempt_id"`
	OrderID       string `json:"order_id"`
	EventID       string `json:"event_id"`
	TransactionID string `json:"transaction_id"`
	AmountMinor   string `json:"amount_minor"`
	Currency      string `json:"currency"`
}

const sandboxFilter = ` FROM payment_channels WHERE method='sandbox' AND account_key='local'
 AND signing_ref='sandbox:local' AND state='enabled'`

// SeedSandbox opts a development database into local simulation. Never re-enable
// a previously disabled merchant or overwrite an operator's signing reference.
func (s *Service) SeedSandbox(ctx context.Context) error {
	if !lifecycle.Allowed("payment_channels", "", "disabled") || !lifecycle.Allowed("payment_channels", "disabled", "enabled") {
		return ErrConflict
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id := newID()
	_, err = tx.ExecContext(ctx, `INSERT INTO payment_channels(id,method,account_key,signing_ref,state)
 VALUES(UNHEX(?),'sandbox','local','sandbox:local','disabled') ON DUPLICATE KEY UPDATE id=id`, id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE payment_channels SET state='enabled' WHERE id=UNHEX(?) AND state='disabled'`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) PaymentMethods(ctx context.Context, userID, orgID string) ([]Method, error) {
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, "SELECT LOWER(HEX(id))"+sandboxFilter).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return []Method{}, nil
	}
	if err != nil {
		return nil, err
	}
	return []Method{{ID: id, Name: "本地模拟支付"}}, nil
}

func lockSandbox(ctx context.Context, tx *sql.Tx, methodID string) error {
	var ok int
	err := tx.QueryRowContext(ctx, "SELECT 1"+sandboxFilter+" AND id=UNHEX(?) LOCK IN SHARE MODE", methodID).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func paymentAmount(raw string) (int64, error) {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != raw {
		return 0, ErrInvalid
	}
	return n, nil
}

// The merchant request key binds the attempt to the exact amount and currency
// at checkout. Multiple customer idempotency keys may refer to this attempt.
func (a Attempt) merchantKey() []byte {
	d := sha256.Sum256([]byte("sandbox/" + a.ID + "/" + a.MethodID + "/" + a.OrderID + "/" + a.AmountMinor + "/" + a.Currency))
	return d[:]
}

// StartCheckout locks the order before inspecting any attempts, including when
// different billing members or client keys race to start the same checkout.
func (s *Service) StartCheckout(ctx context.Context, userID, orgID, orderID, methodID, key string) (Attempt, error) {
	if !validID(orderID) || !validID(methodID) || !validKey(key) {
		return Attempt{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return Attempt{}, err
	}
	defer tx.Rollback()

	digest := sha256.Sum256([]byte(orderID + "/" + methodID))
	var prior []byte
	var ref string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='checkout.start' AND client_key=? FOR UPDATE`, userID, orgID, key).Scan(&prior, &ref)
	replay := err == nil
	if replay && (!bytes.Equal(prior, digest[:]) || !validID(ref)) {
		return Attempt{}, ErrConflict
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Attempt{}, err
	}
	order, err := scanOrder(tx.QueryRowContext(ctx, selectOrders+" WHERE org_id=UNHEX(?) AND id=UNHEX(?) FOR UPDATE", orgID, orderID))
	if err != nil {
		return Attempt{}, err
	}
	if _, err := paymentAmount(order.AmountMinor); err != nil || order.Currency != "CNY" {
		return Attempt{}, ErrConflict
	}
	a := Attempt{ID: ref, OrderID: orderID, MethodID: methodID, AmountMinor: order.AmountMinor, Currency: order.Currency}
	if replay {
		expired, err := lockAttempt(ctx, tx, &a)
		if err != nil {
			return Attempt{}, err
		}
		if a.State == "succeeded" {
			return a, nil
		}
		if expired {
			return Attempt{}, ErrExpired
		}
		if a.State != "pending" {
			return Attempt{}, ErrConflict
		}
	}
	if order.State != "pending" {
		return Attempt{}, ErrConflict
	}
	if err := lockSandbox(ctx, tx, methodID); err != nil {
		return Attempt{}, err
	}
	if replay {
		return a, nil
	}
	if err := ensurePendingAttempt(ctx, tx, &a); err != nil {
		return Attempt{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'checkout.start',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, newID(), userID, orgID, key, digest[:], a.ID)
	if err != nil {
		return Attempt{}, err
	}
	if err := tx.Commit(); err != nil {
		return Attempt{}, err
	}
	return a, nil
}

func lockAttempt(ctx context.Context, tx *sql.Tx, a *Attempt) (bool, error) {
	var expired bool
	var merchantKey []byte
	err := tx.QueryRowContext(ctx, `SELECT state,expires_at<=UTC_TIMESTAMP(6),request_key FROM payment_attempts
 WHERE id=UNHEX(?) AND order_id=UNHEX(?) AND merchant_id=UNHEX(?) FOR UPDATE`, a.ID, a.OrderID, a.MethodID).Scan(&a.State, &expired, &merchantKey)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if !bytes.Equal(a.merchantKey(), merchantKey) {
		return false, ErrConflict
	}
	return expired, nil
}

func ensurePendingAttempt(ctx context.Context, tx *sql.Tx, a *Attempt) error {
	if !lifecycle.Allowed("payment_attempts", "pending", "failed") {
		return ErrConflict
	}
	_, err := tx.ExecContext(ctx, `UPDATE payment_attempts SET state='failed' WHERE order_id=UNHEX(?)
 AND merchant_id=UNHEX(?) AND state='pending' AND expires_at<=UTC_TIMESTAMP(6)`, a.OrderID, a.MethodID)
	if err != nil {
		return err
	}
	var methodID string
	var key []byte
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(merchant_id)),state,request_key FROM payment_attempts
 WHERE order_id=UNHEX(?) AND state<>'failed' LIMIT 1 FOR UPDATE`, a.OrderID).Scan(&a.ID, &methodID, &a.State, &key)
	if err == nil {
		if a.State != "pending" || a.MethodID != methodID || !bytes.Equal(key, a.merchantKey()) {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !lifecycle.Allowed("payment_attempts", "", "created") || !lifecycle.Allowed("payment_attempts", "created", "pending") {
		return ErrConflict
	}
	a.ID, a.State = newID(), "pending"
	_, err = tx.ExecContext(ctx, `INSERT INTO payment_attempts(id,order_id,merchant_id,request_key,state,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,'created',UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE)`, a.ID, a.OrderID, a.MethodID, a.merchantKey())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE payment_attempts SET state='pending' WHERE id=UNHEX(?) AND state='created'", a.ID)
	return err
}
