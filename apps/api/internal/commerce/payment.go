package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strconv"
	"strings"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type Method struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider,omitempty"`
}

type Attempt struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	OrderID     string `json:"order_id"`
	MethodID    string `json:"method_id"`
	AmountMinor string `json:"amount_minor"`
	Currency    string `json:"currency"`
	Provider    string `json:"provider,omitempty"`
	CheckoutURL string `json:"checkout_url,omitempty"`
}

type PaymentEvent struct {
	MethodID      string `json:"method_id"`
	AttemptID     string `json:"attempt_id"`
	OrderID       string `json:"order_id"`
	EventID       string `json:"event_id"`
	TransactionID string `json:"transaction_id"`
	AmountMinor   string `json:"amount_minor"`
	Currency      string `json:"currency"`
	Failure       string `json:"failure,omitempty"`
}

type paymentChannel struct {
	id, method, accountKey, signingRef, state string
}

func loadPaymentChannel(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id string) (paymentChannel, error) {
	var channel paymentChannel
	err := query.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),method,account_key,CAST(signing_ref AS CHAR),state
 FROM payment_channels WHERE id=UNHEX(?) LOCK IN SHARE MODE`, id).Scan(&channel.id, &channel.method, &channel.accountKey,
		&channel.signingRef, &channel.state)
	if errors.Is(err, sql.ErrNoRows) {
		return paymentChannel{}, ErrNotFound
	}
	if err != nil {
		return paymentChannel{}, err
	}
	if channel.state != "enabled" {
		return paymentChannel{}, ErrNotFound
	}
	switch channel.method {
	case "sandbox":
		if channel.accountKey != "local" || channel.signingRef != "sandbox:local" {
			return paymentChannel{}, ErrNotFound
		}
	case "stripe":
		if !strings.HasPrefix(channel.signingRef, "file:/") {
			return paymentChannel{}, ErrNotFound
		}
	default:
		return paymentChannel{}, ErrNotFound
	}
	return channel, nil
}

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
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),method,account_key,CAST(signing_ref AS CHAR)
 FROM payment_channels WHERE state='enabled' ORDER BY method,account_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	methods := []Method{}
	for rows.Next() {
		var id, provider, accountKey, signingRef string
		if err := rows.Scan(&id, &provider, &accountKey, &signingRef); err != nil {
			return nil, err
		}
		if provider != "stripe" && provider != "sandbox" || provider == "sandbox" && (accountKey != "local" || signingRef != "sandbox:local") ||
			provider == "stripe" && !strings.HasPrefix(signingRef, "file:/") {
			continue
		}
		name := accountKey
		if provider == "sandbox" {
			name = "本地模拟支付"
		} else if provider == "stripe" {
			name = "Stripe · " + accountKey
		}
		methods = append(methods, Method{ID: id, Name: name, Provider: provider})
	}
	return methods, rows.Err()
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
	provider := a.Provider
	if provider == "" {
		provider = "sandbox"
	}
	d := sha256.Sum256([]byte(provider + "/" + a.ID + "/" + a.MethodID + "/" + a.OrderID + "/" + a.AmountMinor + "/" + a.Currency))
	return d[:]
}

// StartCheckout locks the order before inspecting any attempts, including when
// different billing members or client keys race to start the same checkout.
func (s *Service) StartCheckout(ctx context.Context, userID, orgID, orderID, methodID, key string) (Attempt, error) {
	return s.startCheckout(ctx, userID, orgID, orderID, methodID, key, "")
}

func (s *Service) startCheckout(ctx context.Context, userID, orgID, orderID, methodID, key, signingRef string) (Attempt, error) {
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
	order, err := scanOrder(tx.QueryRowContext(ctx, selectOrders+" WHERE org_id=UNHEX(?) AND id=UNHEX(?) AND renewal_mandate_id IS NULL FOR UPDATE", orgID, orderID))
	if err != nil {
		return Attempt{}, err
	}
	if order.PaymentPending {
		return Attempt{}, ErrPaymentPending
	}
	if _, err := paymentAmount(order.AmountMinor); err != nil || order.Currency != "CNY" {
		return Attempt{}, ErrConflict
	}
	channel, err := loadPaymentChannel(ctx, tx, methodID)
	if err != nil {
		return Attempt{}, err
	}
	if signingRef != "" && channel.signingRef != signingRef {
		return Attempt{}, ErrConflict
	}
	a := Attempt{ID: ref, OrderID: orderID, MethodID: methodID, AmountMinor: order.AmountMinor,
		Currency: order.Currency, Provider: channel.method}
	if replay {
		expired, err := lockAttempt(ctx, tx, &a)
		if err != nil {
			return Attempt{}, err
		}
		if a.State == "succeeded" {
			return a, nil
		}
		if expired && a.Provider == "stripe" && a.State == "pending" {
			return Attempt{}, ErrPaymentPending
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
	// An external payment may still settle after the local checkout timeout.
	// Only sandbox attempts can be expired without provider confirmation.
	if a.Provider == "sandbox" {
		if _, err := tx.ExecContext(ctx, `UPDATE payment_attempts SET state='failed' WHERE order_id=UNHEX(?)
 AND merchant_id=UNHEX(?) AND state='pending' AND expires_at<=UTC_TIMESTAMP(6)`, a.OrderID, a.MethodID); err != nil {
			return err
		}
	}
	var methodID string
	var key []byte
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(merchant_id)),state,request_key,expires_at<=UTC_TIMESTAMP(6) FROM payment_attempts
 WHERE order_id=UNHEX(?) AND state<>'failed' LIMIT 1 FOR UPDATE`, a.OrderID).Scan(&a.ID, &methodID, &a.State, &key, &expired)
	if err == nil {
		if expired && a.Provider == "stripe" && methodID == a.MethodID {
			return ErrPaymentPending
		}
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
	if err := insertCreatedAttempt(ctx, tx, a); err != nil {
		return err
	}
	a.State = "pending"
	_, err = tx.ExecContext(ctx, `UPDATE payment_attempts SET state='pending',
 dispatch_started_at=IF(?='stripe',UTC_TIMESTAMP(6),NULL)
 WHERE id=UNHEX(?) AND state='created'`, a.Provider, a.ID)
	return err
}

func insertCreatedAttempt(ctx context.Context, tx *sql.Tx, a *Attempt) error {
	if !lifecycle.Allowed("payment_attempts", "", "created") {
		return ErrConflict
	}
	a.ID, a.State = newID(), "created"
	_, err := tx.ExecContext(ctx, `INSERT INTO payment_attempts(id,order_id,merchant_id,request_key,state,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,'created',UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE)`, a.ID, a.OrderID, a.MethodID, a.merchantKey())
	return err
}
