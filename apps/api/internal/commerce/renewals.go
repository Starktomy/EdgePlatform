package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"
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
		!validExternalRef(paymentMethod) {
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
	scope := mustHexStrict(contractID)
	digest := sha256.Sum256([]byte("renewal.configure\x00" + channelID + "\x00" + paymentMethod + "\x00" +
		priceID + "\x00" + strconv.FormatInt(maxMinor, 10)))
	var prior, resultRef []byte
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
	if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates SET revoked_at=UTC_TIMESTAMP(6)
 WHERE contract_id=UNHEX(?) AND revoked_at IS NULL`, contractID); err != nil {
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

type dueRenewal struct {
	id, contractID string
	reference      renewalPaymentRef
	maxMinor       uint64
	dueSeconds     int64
}

// ProcessRenewals charges due mandates at most once per billing period. A
// database advisory lock serializes replicas while Stripe idempotency keys and
// the normal quote/order idempotency keys make retries safe after a crash.
func (s *Service) ProcessRenewals(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 32 {
		return 0, ErrInvalid
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	var acquired sql.NullInt64
	if err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(CONCAT('edge:commerce:renewals:',LEFT(SHA2(DATABASE(),256),48)),30)`).Scan(&acquired); err != nil {
		return 0, err
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return 0, ErrConflict
	}
	defer func() {
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(release, `SELECT RELEASE_LOCK(CONCAT('edge:commerce:renewals:',LEFT(SHA2(DATABASE(),256),48)))`)
	}()
	rows, err := conn.QueryContext(ctx, `SELECT LOWER(HEX(rm.id)),LOWER(HEX(rm.contract_id)),rm.payment_ref,rm.max_minor,
 TIMESTAMPDIFF(SECOND,'1970-01-01',rm.next_due_at)
 FROM renewal_mandates rm JOIN contracts c ON c.id=rm.contract_id
 WHERE rm.revoked_at IS NULL AND rm.next_due_at<=UTC_TIMESTAMP(6) AND c.state='active'
 ORDER BY rm.next_due_at,rm.id LIMIT ?`, limit)
	if err != nil {
		return 0, err
	}
	var queue []dueRenewal
	for rows.Next() {
		var rawRef []byte
		var item dueRenewal
		if err = rows.Scan(&item.id, &item.contractID, &rawRef, &item.maxMinor, &item.dueSeconds); err != nil {
			rows.Close()
			return 0, err
		}
		if json.Unmarshal(rawRef, &item.reference) != nil {
			rows.Close()
			return 0, ErrConflict
		}
		queue = append(queue, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	var failures error
	processed := 0
	for _, item := range queue {
		if err = s.renewMandate(ctx, item); err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		processed++
	}
	return processed, failures
}

func (s *Service) renewMandate(ctx context.Context, item dueRenewal) error {
	ref := item.reference
	if ref.Provider != "stripe" || !validID(ref.ChannelID) || !validID(ref.PriceID) || !validID(ref.OrgID) ||
		!validExternalRef(ref.Customer) || !validExternalRef(ref.PaymentMethod) {
		return ErrInvalid
	}
	var owner, project, plan, state string
	var seconds int64
	err := s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(m.user_id)),LOWER(HEX(c.project_id)),LOWER(HEX(c.plan_version)),
 c.state, COALESCE(TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.valid_until),-1)
 FROM contracts c JOIN projects p ON p.id=c.project_id AND p.org_id=UNHEX(?)
 JOIN memberships m ON m.org_id=p.org_id AND m.audience='customer'
 JOIN identities i ON i.id=m.user_id AND i.audience='customer' AND i.state='active'
 WHERE c.id=UNHEX(?) AND m.role_key IN ('owner','admin','finance')
 ORDER BY FIELD(m.role_key,'owner','admin','finance'),m.user_id LIMIT 1`, ref.OrgID, item.contractID).
		Scan(&owner, &project, &plan, &state, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if state != "active" || seconds <= 0 {
		return s.postponeRenewal(ctx, item.id, 24*60*60)
	}
	var planMatch, period, currency string
	var price uint64
	err = s.db.QueryRowContext(ctx, `SELECT LOWER(HEX(plan_version)),period_key,currency,amount_minor
 FROM prices WHERE id=UNHEX(?)`, ref.PriceID).Scan(&planMatch, &period, &currency, &price)
	if err != nil || planMatch != plan || period != "month" || currency != "CNY" || price > item.maxMinor {
		return s.postponeRenewal(ctx, item.id, 24*60*60)
	}
	periodKey := item.id + "-" + strconv.FormatInt(item.dueSeconds, 10)
	quote, err := s.RenewContractQuote(ctx, owner, ref.OrgID, item.contractID, "auto-q-"+periodKey, ref.PriceID)
	if err != nil {
		return s.postponeRenewal(ctx, item.id, 24*60*60)
	}
	orderID, err := s.Place(ctx, owner, ref.OrgID, "auto-o-"+periodKey, quote.ID)
	if err != nil {
		return err
	}
	var orderState string
	if err = s.db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&orderState); err != nil {
		return err
	}
	if orderState == "completed" || orderState == "paid" || orderState == "fulfilling" {
		if orderState != "completed" {
			if _, err = s.FulfillNext(ctx); err != nil {
				return err
			}
			if err = s.db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&orderState); err != nil {
				return err
			}
		}
		if orderState == "completed" {
			return s.advanceRenewal(ctx, item.id, item.contractID)
		}
		return ErrConflict
	}
	if orderState != "pending" {
		return ErrConflict
	}
	attempt, err := s.StartCheckout(ctx, owner, ref.OrgID, orderID, ref.ChannelID, "auto-a-"+periodKey)
	if err != nil {
		return err
	}
	if attempt.State == "succeeded" {
		return s.advanceAfterFulfillment(ctx, item, orderID)
	}
	var signingRef string
	if err = s.db.QueryRowContext(ctx, `SELECT CAST(signing_ref AS CHAR) FROM payment_channels
 WHERE id=UNHEX(?) AND state='enabled'`, ref.ChannelID).Scan(&signingRef); err != nil {
		return err
	}
	provider, err := loadStripeProvider(signingRef)
	if err != nil {
		return err
	}
	defer clear(provider.secretKey)
	defer clear(provider.webhookSecret)
	intent, err := provider.chargeOffSession(ctx, ref.Customer, ref.PaymentMethod, attempt.AmountMinor,
		attempt.Currency, attempt.ID, orderID)
	if err != nil {
		return err
	}
	switch intent.Status {
	case "succeeded":
		event := PaymentEvent{MethodID: ref.ChannelID, AttemptID: attempt.ID, OrderID: orderID,
			EventID: "evt_renew_" + attempt.ID, TransactionID: intent.ID,
			AmountMinor: attempt.AmountMinor, Currency: attempt.Currency}
		if _, err = s.bookProviderPayment(ctx, event, "stripe"); err != nil {
			return err
		}
		return s.advanceAfterFulfillment(ctx, item, orderID)
	case "processing":
		_ = s.postponeRenewal(ctx, item.id, 15*60)
		return nil
	default:
		state := "unknown"
		if intent.Status == "requires_payment_method" || intent.Status == "canceled" {
			state = "failed"
		}
		if lifecycle.Allowed("payment_attempts", "pending", state) {
			_, _ = s.db.ExecContext(ctx, "UPDATE payment_attempts SET state=? WHERE id=UNHEX(?) AND state='pending'", state, attempt.ID)
		}
		return s.postponeRenewal(ctx, item.id, 24*60*60)
	}
}

func (s *Service) advanceAfterFulfillment(ctx context.Context, item dueRenewal, orderID string) error {
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := s.FulfillNext(ctx); err != nil {
			return err
		}
		var state string
		if err := s.db.QueryRowContext(ctx, "SELECT state FROM orders WHERE id=UNHEX(?)", orderID).Scan(&state); err != nil {
			return err
		}
		if state == "completed" {
			return s.advanceRenewal(ctx, item.id, item.contractID)
		}
		if state != "paid" && state != "fulfilling" {
			return ErrConflict
		}
	}
	return ErrConflict
}

func (s *Service) advanceRenewal(ctx context.Context, mandateID, contractID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE renewal_mandates rm JOIN contracts c ON c.id=rm.contract_id
 SET rm.next_due_at=DATE_SUB(c.valid_until,INTERVAL 3 DAY)
 WHERE rm.id=UNHEX(?) AND rm.contract_id=UNHEX(?) AND rm.revoked_at IS NULL AND c.state='active'
 AND DATE_SUB(c.valid_until,INTERVAL 3 DAY)>UTC_TIMESTAMP(6)`, mandateID, contractID)
	return err
}

func (s *Service) postponeRenewal(ctx context.Context, mandateID string, seconds int) error {
	_, err := s.db.ExecContext(ctx, `UPDATE renewal_mandates SET next_due_at=UTC_TIMESTAMP(6)+INTERVAL ? SECOND
 WHERE id=UNHEX(?) AND revoked_at IS NULL`, seconds, mandateID)
	return err
}
