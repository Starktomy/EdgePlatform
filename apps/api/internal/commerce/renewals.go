package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
)

func (s *Service) RenewContractQuote(ctx context.Context, userID, orgID, contractID, key, priceID string) (Quote, error) {
	if !validID(contractID) || !validID(priceID) || !validKey(key) {
		return Quote{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return Quote{}, err
	}
	var project string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(c.project_id)) FROM contracts c
 JOIN projects p ON p.id=c.project_id AND p.org_id=?
 WHERE c.id=UNHEX(?) AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)`, mustHexStrict(orgID), contractID).Scan(&project)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return Quote{}, ErrNotFound
	}
	if err != nil {
		_ = tx.Rollback()
		return Quote{}, err
	}
	_ = tx.Rollback()
	return s.Quote(ctx, userID, orgID, key, QuoteInput{ProjectID: project, Currency: "CNY", Items: []QuoteItem{{
		PriceID: priceID, Quantity: 1, ContractID: contractID,
	}}})
}

type RenewalMandate struct {
	ID         string `json:"id"`
	ContractID string `json:"contract_id"`
	NextDueAt  string `json:"next_due_at"`
	MaxMinor   string `json:"max_minor"`
	Currency   string `json:"currency"`
	AutoRenew  bool   `json:"auto_renew"`
}

type AutoRenewState struct {
	ContractID string `json:"contract_id"`
	AutoRenew  bool   `json:"auto_renew"`
	MandateID  string `json:"mandate_id,omitempty"`
}

type renewalPaymentRef struct {
	Provider      string `json:"provider"`
	ChannelID     string `json:"channel_id"`
	Customer      string `json:"customer"`
	PaymentMethod string `json:"payment_method"`
	PriceID       string `json:"price_id"`
	OrgID         string `json:"org_id"`
}

func (s *Service) ConfigureRenewalMandate(ctx context.Context, userID, orgID, contractID, key, channelID,
	paymentMethod, priceID string, maxMinor int64) (RenewalMandate, error) {
	if !validID(contractID) || !validKey(key) || !validID(channelID) || !validID(priceID) || maxMinor <= 0 ||
		!stripeResourceID(paymentMethod, "pm_") {
		return RenewalMandate{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return RenewalMandate{}, err
	}
	defer tx.Rollback()
	var project, plan, state string
	var seconds int64
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(c.project_id)),LOWER(HEX(c.plan_version)),c.state,
 COALESCE(TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.valid_until),-1)
 FROM contracts c JOIN projects p ON p.id=c.project_id AND p.org_id=UNHEX(?)
 WHERE c.id=UNHEX(?) LOCK IN SHARE MODE`, orgID, contractID).Scan(&project, &plan, &state, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, ErrNotFound
	}
	if err != nil {
		return RenewalMandate{}, err
	}
	if state != "active" || seconds <= 0 {
		return RenewalMandate{}, ErrConflict
	}
	scope := mustHexStrict(contractID)
	digest := sha256.Sum256([]byte("renewal.configure\x00" + channelID + "\x00" + paymentMethod + "\x00" +
		priceID + "\x00" + strconv.FormatInt(maxMinor, 10)))
	var prior, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='renewal.configure' AND client_key=?`,
		userID, scope, []byte(key)).Scan(&prior, &resultRef)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || len(resultRef) != 16 {
			return RenewalMandate{}, ErrConflict
		}
		return loadRenewalMandateTx(ctx, tx, resultRef)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, err
	}
	var priceAmount uint64
	var planMatch, period, currency string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(plan_version)),period_key,currency,amount_minor
 FROM prices WHERE id=UNHEX(?)`, priceID).Scan(&planMatch, &period, &currency, &priceAmount)
	if errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, ErrNotFound
	}
	if err != nil {
		return RenewalMandate{}, err
	}
	if planMatch != plan || period != "month" || currency != "CNY" || uint64(maxMinor) < priceAmount {
		return RenewalMandate{}, ErrConflict
	}
	channel, err := loadPaymentChannel(ctx, tx, channelID)
	if err != nil || channel.method != "stripe" {
		return RenewalMandate{}, ErrNotFound
	}
	if err = tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return RenewalMandate{}, err
	}

	provider, err := loadStripeProvider(channel.signingRef)
	if err != nil {
		return RenewalMandate{}, err
	}
	defer clear(provider.secretKey)
	defer clear(provider.webhookSecret)
	customer, err := provider.createRecurringCustomer(ctx, paymentMethod, orgID, contractID)
	if err != nil {
		return RenewalMandate{}, err
	}
	reference, err := json.Marshal(renewalPaymentRef{Provider: "stripe", ChannelID: channelID,
		Customer: customer, PaymentMethod: paymentMethod, PriceID: priceID, OrgID: orgID})
	if err != nil || len(reference) > 512 {
		return RenewalMandate{}, ErrInvalid
	}

	tx, _, err = s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return RenewalMandate{}, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(c.project_id)),LOWER(HEX(c.plan_version)),c.state,
 COALESCE(TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.valid_until),-1)
 FROM contracts c JOIN projects p ON p.id=c.project_id AND p.org_id=UNHEX(?)
 WHERE c.id=UNHEX(?) FOR UPDATE`, orgID, contractID).Scan(&project, &plan, &state, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, ErrNotFound
	}
	if err != nil {
		return RenewalMandate{}, err
	}
	if state != "active" || seconds <= 0 {
		return RenewalMandate{}, ErrConflict
	}
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='renewal.configure' AND client_key=? FOR UPDATE`,
		userID, scope, []byte(key)).Scan(&prior, &resultRef)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || len(resultRef) != 16 {
			return RenewalMandate{}, ErrConflict
		}
		return loadRenewalMandateTx(ctx, tx, resultRef)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates SET revoked_at=UTC_TIMESTAMP(6)
 WHERE contract_id=UNHEX(?) AND revoked_at IS NULL`, contractID); err != nil {
		return RenewalMandate{}, err
	}
	if err = cancelUndispatchedRenewalsTx(ctx, tx, contractID); err != nil {
		return RenewalMandate{}, err
	}
	id := newID()
	dueSeconds := seconds - 3*24*60*60
	if dueSeconds < 60 {
		dueSeconds = 60
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO renewal_mandates
 (id,contract_id,payment_ref,max_minor,currency,next_due_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,UTC_TIMESTAMP(6)+INTERVAL ? SECOND)`, id, contractID, reference,
		uint64(maxMinor), currency, dueSeconds); err != nil {
		return RenewalMandate{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'renewal.configure',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), userID, scope, []byte(key), digest[:], mustHexStrict(id)); err != nil {
		return RenewalMandate{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'renewal.configure',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), orgID, userID, id, auditRequestID(ctx), digest[:]); err != nil {
		return RenewalMandate{}, err
	}
	mandate, err := loadRenewalMandateTx(ctx, tx, mustHexStrict(id))
	if err != nil {
		return RenewalMandate{}, err
	}
	if err = tx.Commit(); err != nil {
		return RenewalMandate{}, err
	}
	return mandate, nil
}

func loadRenewalMandateTx(ctx context.Context, tx *sql.Tx, id []byte) (RenewalMandate, error) {
	var mandate RenewalMandate
	var maxMinor uint64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(contract_id)),max_minor,currency,
 DATE_FORMAT(next_due_at,'%Y-%m-%dT%H:%i:%s.%fZ') FROM renewal_mandates
 WHERE id=? AND revoked_at IS NULL`, id).Scan(&mandate.ID, &mandate.ContractID, &maxMinor, &mandate.Currency, &mandate.NextDueAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RenewalMandate{}, ErrNotFound
	}
	if err != nil {
		return RenewalMandate{}, err
	}
	mandate.MaxMinor, mandate.AutoRenew = strconv.FormatUint(maxMinor, 10), true
	return mandate, nil
}

func (s *Service) SetAutoRenew(ctx context.Context, userID, orgID, contractID string, autoRenew bool, mandateID, key string) (AutoRenewState, error) {
	if !validID(contractID) || !validKey(key) || autoRenew && mandateID != "" && !validID(mandateID) ||
		!autoRenew && mandateID != "" {
		return AutoRenewState{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, true, true)
	if err != nil {
		return AutoRenewState{}, err
	}
	defer tx.Rollback()
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM contracts c JOIN projects p ON p.id=c.project_id AND p.org_id=UNHEX(?)
 WHERE c.id=UNHEX(?) AND c.state='active' FOR UPDATE`, orgID, contractID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return AutoRenewState{}, ErrNotFound
	}
	if err != nil {
		return AutoRenewState{}, err
	}
	digest := sha256.Sum256([]byte("renewal.set\x00" + contractID + "\x00" + strconv.FormatBool(autoRenew) + "\x00" + mandateID))
	var prior, stored []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='renewal.set' AND client_key=? FOR UPDATE`,
		userID, contractID, key).Scan(&prior, &stored)
	if err == nil {
		var result AutoRenewState
		if !bytes.Equal(prior, digest[:]) || json.Unmarshal(stored, &result) != nil || result.ContractID != contractID {
			return AutoRenewState{}, ErrConflict
		}
		return result, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return AutoRenewState{}, err
	}
	if autoRenew {
		query := `SELECT LOWER(HEX(id)) FROM renewal_mandates WHERE contract_id=UNHEX(?) AND revoked_at IS NULL`
		args := []any{contractID}
		if mandateID != "" {
			query += " AND id=UNHEX(?)"
			args = append(args, mandateID)
		}
		err = tx.QueryRowContext(ctx, query+" ORDER BY next_due_at LIMIT 1 FOR UPDATE", args...).Scan(&mandateID)
		if errors.Is(err, sql.ErrNoRows) {
			return AutoRenewState{}, ErrNotFound
		}
		if err != nil {
			return AutoRenewState{}, err
		}
	} else {
		if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates SET revoked_at=UTC_TIMESTAMP(6)
 WHERE contract_id=UNHEX(?) AND revoked_at IS NULL`, contractID); err != nil {
			return AutoRenewState{}, err
		}
		if err = cancelUndispatchedRenewalsTx(ctx, tx, contractID); err != nil {
			return AutoRenewState{}, err
		}
		mandateID = ""
	}
	result := AutoRenewState{ContractID: contractID, AutoRenew: autoRenew, MandateID: mandateID}
	raw, err := json.Marshal(result)
	if err != nil {
		return AutoRenewState{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'renewal.set',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), userID, contractID, key, digest[:], raw); err != nil {
		return AutoRenewState{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'renewal.set',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), orgID, userID, contractID, auditRequestID(ctx), digest[:]); err != nil {
		return AutoRenewState{}, err
	}
	if err = tx.Commit(); err != nil {
		return AutoRenewState{}, err
	}
	return result, nil
}

func cancelUndispatchedRenewalsTx(ctx context.Context, tx *sql.Tx, contractID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(o.id)),LOWER(HEX(a.id))
 FROM orders o
 JOIN renewal_mandates rm ON rm.id=o.renewal_mandate_id
 JOIN payment_attempts a ON a.order_id=o.id
 WHERE rm.contract_id=UNHEX(?) AND rm.revoked_at IS NOT NULL
 AND o.state='pending' AND a.state='created'
 AND a.dispatch_started_at IS NULL AND a.provider_ref IS NULL FOR UPDATE`, contractID)
	if err != nil {
		return err
	}
	type pair struct{ orderID, attemptID string }
	var pending []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.orderID, &p.attemptID); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range pending {
		if _, err := tx.ExecContext(ctx, `UPDATE payment_attempts SET state='failed' WHERE id=UNHEX(?) AND state='created'`, p.attemptID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE orders SET state='cancelled' WHERE id=UNHEX(?) AND state='pending'`, p.orderID); err != nil {
			return err
		}
	}
	return nil
}
