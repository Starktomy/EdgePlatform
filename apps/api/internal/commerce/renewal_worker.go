package commerce

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type dueRenewal struct {
	id, contractID, due string
	raw                 []byte
	reference           renewalPaymentRef
}

// A known intent can be retrieved without initiating a new charge. Include
// attempts created before the dispatch marker was added as well.
const pendingRenewalIntent = `EXISTS (SELECT 1 FROM orders o
 JOIN payment_attempts a ON a.order_id=o.id
 WHERE o.renewal_mandate_id=rm.id AND o.renewal_due_at=rm.next_due_at
 AND o.state='pending' AND a.state='pending' AND a.provider_ref IS NOT NULL)`

// ProcessRenewals claims individual periods. Retry delays never change the
// due timestamp, which identifies the same order across workers and restarts.
func (s *Service) ProcessRenewals(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 32 {
		return 0, ErrInvalid
	}
	var queue []dueRenewal
	seen := make(map[string]struct{})
	scanQueue := func(query string) error {
		rows, err := s.db.QueryContext(ctx, query, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item dueRenewal
			if err = rows.Scan(&item.id, &item.contractID, &item.raw, &item.due); err != nil {
				return err
			}
			if _, ok := seen[item.id]; ok || len(queue) >= limit {
				continue
			}
			seen[item.id] = struct{}{}
			queue = append(queue, item)
		}
		return rows.Err()
	}
	if err := scanQueue(`SELECT LOWER(HEX(rm.id)),LOWER(HEX(rm.contract_id)),rm.payment_ref,
 DATE_FORMAT(rm.next_due_at,'%Y-%m-%d %H:%i:%s.%f')
 FROM renewal_mandates rm JOIN contracts c ON c.id=rm.contract_id
 WHERE rm.revoked_at IS NULL AND rm.next_due_at<=UTC_TIMESTAMP(6)
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)
 AND (rm.retry_at IS NULL OR rm.retry_at<=UTC_TIMESTAMP(6))
 ORDER BY COALESCE(rm.retry_at,rm.next_due_at),rm.id LIMIT ?`); err != nil {
		return 0, err
	}
	if len(queue) < limit {
		if err := scanQueue(`SELECT LOWER(HEX(rm.id)),LOWER(HEX(rm.contract_id)),rm.payment_ref,
 DATE_FORMAT(rm.next_due_at,'%Y-%m-%d %H:%i:%s.%f')
 FROM payment_attempts a
 JOIN orders o ON o.id=a.order_id
 JOIN renewal_mandates rm ON rm.id=o.renewal_mandate_id
 WHERE a.state='pending' AND a.provider_ref IS NOT NULL
 AND o.state='pending' AND o.renewal_due_at=rm.next_due_at
 AND rm.next_due_at<=UTC_TIMESTAMP(6)
 AND (rm.retry_at IS NULL OR rm.retry_at<=UTC_TIMESTAMP(6))
 ORDER BY COALESCE(rm.retry_at,rm.next_due_at),rm.id LIMIT ?`); err != nil {
			return 0, err
		}
	}
	var failures error
	processed := 0
	for _, item := range queue {
		result, err := s.db.ExecContext(ctx, `UPDATE renewal_mandates rm SET retry_at=UTC_TIMESTAMP(6)+INTERVAL 2 MINUTE
 WHERE rm.id=UNHEX(?) AND rm.next_due_at=? AND (rm.revoked_at IS NULL OR `+pendingRenewalIntent+`)
 AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6))`, item.id, item.due)
		if err != nil {
			return processed, errors.Join(failures, err)
		}
		n, err := result.RowsAffected()
		if err != nil {
			return processed, errors.Join(failures, err)
		}
		if n == 0 {
			continue
		}
		if err = s.renewMandate(ctx, item); err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		processed++
	}
	return processed, failures
}

func (s *Service) renewMandate(ctx context.Context, item dueRenewal) error {
	if json.Unmarshal(item.raw, &item.reference) != nil {
		return ErrInvalid
	}
	ref := item.reference
	if ref.Provider != "stripe" || !validID(ref.ChannelID) || !validID(ref.PriceID) || !validID(ref.OrgID) ||
		!validExternalRef(ref.Customer) || !validExternalRef(ref.PaymentMethod) {
		return ErrInvalid
	}
	var orderID, state string
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),state FROM orders
 WHERE renewal_mandate_id=UNHEX(?) AND renewal_due_at=? AND org_id=UNHEX(?)`,
		item.id, item.due, ref.OrgID).Scan(&orderID, &state)
	if errors.Is(err, sql.ErrNoRows) {
		orderID, err = s.createRenewalOrder(ctx, item)
		state = "pending"
	}
	if err != nil {
		return err
	}
	switch state {
	case "paid", "fulfilling":
		_, err = s.FulfillNext(ctx)
		return err
	case "completed":
		return nil
	case "pending":
		return s.dispatchRenewal(ctx, item, orderID)
	default:
		return ErrConflict
	}
}

func (s *Service) createRenewalOrder(ctx context.Context, item dueRenewal) (string, error) {
	ref := item.reference
	// Avoid generating quotes on every poll when a manual order is open
	// or a queued mandate has already been replaced. Placement repeats
	// these checks under locks.
	var available bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM renewal_mandates rm
 JOIN prices pr ON pr.id=UNHEX(?) WHERE rm.id=UNHEX(?) AND rm.revoked_at IS NULL AND rm.next_due_at=?
 AND rm.max_minor>=pr.amount_minor AND rm.currency=pr.currency
 AND NOT EXISTS(SELECT 1 FROM contract_changes cc JOIN order_items i ON i.id=cc.item_id
 JOIN orders o ON o.id=i.order_id WHERE cc.contract_id=rm.contract_id AND o.state IN ('pending','paid','fulfilling')))`,
		ref.PriceID, item.id, item.due).Scan(&available); err != nil {
		return "", err
	}
	if !available {
		return "", ErrConflict
	}
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(m.user_id)) FROM memberships m
 JOIN identities i ON i.id=m.user_id AND i.audience='customer' AND i.state='active'
 WHERE m.org_id=UNHEX(?) AND m.audience='customer' AND m.role_key IN ('owner','admin','finance')
 ORDER BY FIELD(m.role_key,'owner','admin','finance'),m.user_id LIMIT 1`, ref.OrgID).Scan(&owner)
	if err != nil {
		return "", err
	}
	// A crash before placement may leave an expired quote. The database
	// uniqueness constraint on the period protects a fresh replacement.
	quote, err := s.RenewContractQuote(ctx, owner, ref.OrgID, item.contractID, newID(), ref.PriceID)
	if err != nil {
		return "", err
	}
	return s.place(ctx, owner, ref.OrgID, newID(), quote.ID, &item)
}

func (item dueRenewal) lock(ctx context.Context, tx *sql.Tx, amount string) error {
	minor, err := paymentAmount(amount)
	if err != nil {
		return err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT rm.payment_ref FROM contracts c
 JOIN renewal_mandates rm ON rm.contract_id=c.id JOIN projects p ON p.id=c.project_id
 WHERE c.id=UNHEX(?) AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) AND p.org_id=UNHEX(?)
 AND rm.id=UNHEX(?) AND rm.revoked_at IS NULL AND rm.currency='CNY' AND rm.max_minor>=?
 AND rm.next_due_at=? AND rm.next_due_at<=UTC_TIMESTAMP(6) FOR UPDATE`,
		item.contractID, item.reference.OrgID, item.id, minor, item.due).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(raw, item.raw) {
		return ErrConflict
	}
	return err
}

func (item dueRenewal) bindOrder(ctx context.Context, tx *sql.Tx, orderID string, q Quote, snap snapshot) error {
	if len(snap.Lines) != 1 || snap.Lines[0].ContractID != item.contractID ||
		snap.Lines[0].PriceID != item.reference.PriceID || snap.Lines[0].Period != "month" || q.Currency != "CNY" {
		return ErrConflict
	}
	if err := item.lock(ctx, tx, q.AmountMinor); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE orders SET renewal_mandate_id=UNHEX(?),renewal_due_at=?
 WHERE id=UNHEX(?)`, item.id, item.due, orderID); err != nil {
		return err
	}
	channel, err := loadPaymentChannel(ctx, tx, item.reference.ChannelID)
	if err != nil || channel.method != "stripe" {
		return ErrConflict
	}
	// Persist the provider idempotency key before any request can leave.
	a := Attempt{OrderID: orderID, MethodID: channel.id, Provider: channel.method, AmountMinor: q.AmountMinor, Currency: q.Currency}
	// Only a committed created row proves the provider has never been
	// contacted, including when restoring a database predating dispatch markers.
	return insertCreatedAttempt(ctx, tx, &a)
}

func (s *Service) dispatchRenewal(ctx context.Context, item dueRenewal, orderID string) error {
	channel, err := loadPaymentChannel(ctx, s.db, item.reference.ChannelID)
	if err != nil {
		return err
	}
	if channel.method != "stripe" {
		return ErrConflict
	}
	provider, err := loadStripeProvider(channel.signingRef)
	if err != nil {
		return err
	}
	defer clear(provider.secretKey)
	defer clear(provider.webhookSecret)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ref := item.reference
	a := Attempt{MethodID: ref.ChannelID, Provider: ref.Provider, OrderID: orderID}
	var existing string
	var key []byte
	var expired bool
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(a.id)),a.request_key,o.amount_minor,o.currency,
 COALESCE(a.provider_ref,''),a.expires_at<=UTC_TIMESTAMP(6),a.state
 FROM orders o JOIN payment_attempts a ON a.order_id=o.id
 WHERE o.id=UNHEX(?) AND o.org_id=UNHEX(?) AND o.renewal_mandate_id=UNHEX(?) AND o.renewal_due_at=?
 AND o.state='pending' AND a.state IN ('created','pending') AND a.merchant_id=UNHEX(?)
 AND (a.state='pending' OR (a.dispatch_started_at IS NULL AND a.provider_ref IS NULL)) FOR UPDATE`,
		orderID, ref.OrgID, item.id, item.due, ref.ChannelID).Scan(&a.ID, &key, &a.AmountMinor, &a.Currency, &existing, &expired, &a.State)
	if err != nil {
		return err
	}
	if !bytes.Equal(key, a.merchantKey()) || a.Currency != "CNY" || existing == "" && expired && a.State != "created" {
		// An unknown outcome past the local resubmission window requires
		// a signed receipt or manual reconciliation, never a fresh intent.
		return ErrConflict
	}
	var signingRef string
	if err = tx.QueryRowContext(ctx, `SELECT CAST(signing_ref AS CHAR) FROM payment_channels
 WHERE id=UNHEX(?) AND method='stripe' AND state='enabled' LOCK IN SHARE MODE`, ref.ChannelID).Scan(&signingRef); err != nil {
		return err
	}
	if signingRef != channel.signingRef {
		return ErrConflict
	}
	if existing == "" {
		// Serialize dispatch with revocation. Every POST, even a retry of the
		// same idempotency key, requires a currently authorized mandate.
		if err = item.lock(ctx, tx, a.AmountMinor); err != nil {
			return err
		}
		if a.State == "created" && !lifecycle.Allowed("payment_attempts", "created", "pending") {
			return ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `UPDATE payment_attempts
 SET expires_at=IF(state='created',UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE,expires_at),
 dispatch_started_at=COALESCE(dispatch_started_at,UTC_TIMESTAMP(6)),state='pending' WHERE id=UNHEX(?)`, a.ID); err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	intent, err := provider.resolveOffSession(ctx, ref.Customer, ref.PaymentMethod, a.AmountMinor,
		a.Currency, a.ID, orderID, existing)
	if err != nil {
		return err
	}

	return s.finishRenewal(ctx, item, a, intent)
}

// Reconcile the dispatched attempt, even if authorization for future charges
// expired in flight. Lock in the same order as webhook settlement.
func (s *Service) finishRenewal(ctx context.Context, item dueRenewal, a Attempt, intent stripePaymentIntent) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state, saved string
	err = tx.QueryRowContext(ctx, `SELECT state FROM orders
 WHERE id=UNHEX(?) AND org_id=UNHEX(?) AND renewal_mandate_id=UNHEX(?) AND renewal_due_at=?
 AND amount_minor=? AND currency=? FOR UPDATE`, a.OrderID, item.reference.OrgID, item.id, item.due,
		a.AmountMinor, a.Currency).Scan(&state)
	if err != nil {
		return err
	}
	if _, err = lockAttempt(ctx, tx, &a); err != nil {
		return err
	}
	var dispatched bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(provider_ref,''),dispatch_started_at IS NOT NULL
 FROM payment_attempts WHERE id=UNHEX(?)`, a.ID).Scan(&saved, &dispatched); err != nil {
		return err
	}
	if saved != "" && saved != intent.ID || saved == "" && !dispatched {
		return ErrConflict
	}
	if a.State == "failed" && state == "cancelled" && saved == intent.ID && intent.Status == "canceled" {
		return tx.Commit()
	}
	if a.State == "succeeded" && saved == intent.ID {
		// A verified webhook has already booked this intent. A delayed
		// processing or decline response must never undo that settlement.
		return tx.Commit()
	}
	if state != "pending" || a.State != "pending" {
		return ErrConflict
	}
	if saved == "" {
		if err = renewalTransition(tx.ExecContext(ctx, `UPDATE payment_attempts SET provider_ref=?
 WHERE id=UNHEX(?) AND state='pending' AND provider_ref IS NULL`, intent.ID, a.ID)); err != nil {
			return err
		}
	}
	switch intent.Status {
	case "succeeded":
		if err = tx.Commit(); err != nil {
			return err
		}
		// Keep the intent ID even for an unexpected capture amount. Recovery
		// must retrieve that charge without initiating another one.
		if !intent.collectedInFull() {
			return ErrConflict
		}
		event := PaymentEvent{MethodID: a.MethodID, AttemptID: a.ID, OrderID: a.OrderID,
			EventID: "evt_renew_" + a.ID, TransactionID: intent.ID, AmountMinor: a.AmountMinor, Currency: a.Currency}
		if _, err = s.bookProviderPayment(ctx, event, "stripe"); err != nil {
			return err
		}
		_, err = s.FulfillNext(ctx)
		return err
	case "requires_payment_method", "canceled", "requires_action":
		// A declined method or interactive 3DS challenge needs fresh customer authorization.
		if !lifecycle.Allowed("payment_attempts", "pending", "failed") {
			return ErrConflict
		}
		if err = renewalTransition(tx.ExecContext(ctx, "UPDATE payment_attempts SET state='failed' WHERE id=UNHEX(?) AND state='pending'", a.ID)); err != nil {
			return err
		}
		if err = cancelRenewalOrder(ctx, tx, a.OrderID, item.id); err != nil {
			return err
		}
	default:
		// Processing must never create a second intent. Later workers can
		// only retrieve the saved one.
		if _, err = tx.ExecContext(ctx, "UPDATE renewal_mandates SET retry_at=UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE WHERE id=UNHEX(?)", item.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func cancelRenewalOrder(ctx context.Context, tx *sql.Tx, orderID, mandateID string) error {
	if !lifecycle.Allowed("orders", "pending", "cancelled") {
		return ErrConflict
	}
	if err := renewalTransition(tx.ExecContext(ctx, "UPDATE orders SET state='cancelled' WHERE id=UNHEX(?) AND state='pending'", orderID)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE renewal_mandates SET revoked_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?) AND revoked_at IS NULL", mandateID)
	return err
}

func renewalTransition(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}
