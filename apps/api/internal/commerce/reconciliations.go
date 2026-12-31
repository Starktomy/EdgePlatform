package commerce

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type Reconciliation struct {
	ID            string `json:"id"`
	MerchantID    string `json:"merchant_id"`
	BusinessDay   string `json:"business_day"`
	Currency      string `json:"currency"`
	ReportedMinor string `json:"reported_minor"`
	BookedMinor   string `json:"booked_minor"`
	State         string `json:"state"`
}

// Subtract unsigned aggregates before narrowing the result to a signed BIGINT.
func reconciliationNet(booked, refunded uint64) (int64, error) {
	if booked >= refunded {
		if booked-refunded > math.MaxInt64 {
			return 0, ErrConflict
		}
		return int64(booked - refunded), nil
	}
	const negativeLimit = uint64(math.MaxInt64) + 1
	switch delta := refunded - booked; {
	case delta > negativeLimit:
		return 0, ErrConflict
	case delta == negativeLimit:
		return math.MinInt64, nil
	default:
		return -int64(delta), nil
	}
}

func (s *Service) ReconcilePaymentChannel(ctx context.Context, actor, key, channelID, businessDay, currency string,
	reportedMinor int64) (Reconciliation, error) {
	if !validID(actor) || !validKey(key) || !validID(channelID) || len(currency) != 3 || currency != "CNY" {
		return Reconciliation{}, ErrInvalid
	}
	day, err := time.Parse("2006-01-02", businessDay)
	if err != nil || day.Format("2006-01-02") != businessDay {
		return Reconciliation{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Reconciliation{}, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor, true); err != nil {
		return Reconciliation{}, err
	}
	digest := sha256.Sum256([]byte("payment.reconcile\x00" + channelID + "\x00" + businessDay + "\x00" +
		currency + "\x00" + strconv.FormatInt(reportedMinor, 10)))
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='payment.reconcile' AND client_key=? FOR UPDATE`,
		actor, channelID, []byte(key)).Scan(&prior)
	if err == nil {
		if string(prior) != string(digest[:]) {
			return Reconciliation{}, ErrConflict
		}
		return loadReconciliationByMerchantTx(ctx, tx, channelID, day, currency)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Reconciliation{}, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM payment_channels WHERE id=UNHEX(?) LOCK IN SHARE MODE`,
		channelID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return Reconciliation{}, ErrNotFound
	}
	if err != nil {
		return Reconciliation{}, err
	}
	var booked uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(p.amount_minor),0)
 FROM payments p JOIN orders o ON o.id=p.order_id
 JOIN journal_entries j ON j.org_id=o.org_id AND j.currency=p.currency
  AND j.reason='payment.booked' AND j.source_key=LOWER(HEX(p.id))
 WHERE p.merchant_id=UNHEX(?) AND p.currency=? AND j.posted_at>=? AND j.posted_at<DATE_ADD(?,INTERVAL 1 DAY)`,
		channelID, currency, day, day).Scan(&booked); err != nil {
		return Reconciliation{}, err
	}
	var refunded uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(r.amount_minor),0)
 FROM refunds r JOIN payments p ON p.id=r.payment_id JOIN orders o ON o.id=p.order_id
 JOIN journal_entries j ON j.org_id=o.org_id AND j.currency=p.currency
  AND j.reason='refund.settled' AND j.source_key=LOWER(HEX(r.id))
 WHERE p.merchant_id=UNHEX(?) AND p.currency=? AND r.state='settled'
  AND j.posted_at>=? AND j.posted_at<DATE_ADD(?,INTERVAL 1 DAY)`,
		channelID, currency, day, day).Scan(&refunded); err != nil {
		return Reconciliation{}, err
	}
	net, err := reconciliationNet(booked, refunded)
	if err != nil {
		return Reconciliation{}, err
	}
	state := "discrepancy"
	if net == reportedMinor {
		state = "matched"
	}
	if !lifecycle.Allowed("reconciliations", "", "open") || !lifecycle.Allowed("reconciliations", "open", state) {
		return Reconciliation{}, ErrConflict
	}
	id := newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO reconciliations
 (id,merchant_id,business_day,currency,reported_minor,booked_minor,state,evidence_ref)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,'open',?)`, id, channelID, businessDay, currency, reportedMinor, net,
		[]byte(actor+":"+key)); err != nil {
		if strings.Contains(err.Error(), "1062") {
			return Reconciliation{}, ErrConflict
		}
		return Reconciliation{}, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE reconciliations SET state=? WHERE id=UNHEX(?) AND state='open'", state, id); err != nil {
		return Reconciliation{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'payment.reconcile',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), actor, mustHexStrict(channelID), []byte(key), digest[:], mustHexStrict(id)); err != nil {
		return Reconciliation{}, err
	}
	result := Reconciliation{ID: id, MerchantID: channelID, BusinessDay: businessDay, Currency: currency,
		ReportedMinor: strconv.FormatInt(reportedMinor, 10), BookedMinor: strconv.FormatInt(net, 10), State: state}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(REPEAT('00',16)),?,'payment.reconciled',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), actor, id, auditRequestID(ctx), digest[:]); err != nil {
		return Reconciliation{}, err
	}
	if err = tx.Commit(); err != nil {
		return Reconciliation{}, err
	}
	return result, nil
}

func loadReconciliationByMerchantTx(ctx context.Context, tx *sql.Tx, channelID string, day time.Time, currency string) (Reconciliation, error) {
	var result Reconciliation
	var reported, booked int64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(merchant_id)),DATE_FORMAT(business_day,'%Y-%m-%d'),currency,reported_minor,booked_minor,state
 FROM reconciliations WHERE merchant_id=UNHEX(?) AND business_day=? AND currency=?`, channelID, day, currency).Scan(
		&result.ID, &result.MerchantID, &result.BusinessDay, &result.Currency, &reported, &booked, &result.State)
	if errors.Is(err, sql.ErrNoRows) {
		return Reconciliation{}, ErrNotFound
	}
	if err != nil {
		return Reconciliation{}, err
	}
	result.ReportedMinor, result.BookedMinor = strconv.FormatInt(reported, 10), strconv.FormatInt(booked, 10)
	return result, nil
}

func (s *Service) ReconciliationsPage(ctx context.Context, actor, after string, limit int) ([]Reconciliation, error) {
	if !validID(actor) || !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(merchant_id)),DATE_FORMAT(business_day,'%Y-%m-%d'),currency,
 reported_minor,booked_minor,state FROM reconciliations
 WHERE ?='' OR id>UNHEX(?) ORDER BY id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Reconciliation, 0)
	for rows.Next() {
		var item Reconciliation
		var reported, booked int64
		if err = rows.Scan(&item.ID, &item.MerchantID, &item.BusinessDay, &item.Currency, &reported, &booked, &item.State); err != nil {
			return nil, err
		}
		item.ReportedMinor, item.BookedMinor = strconv.FormatInt(reported, 10), strconv.FormatInt(booked, 10)
		out = append(out, item)
	}
	return out, rows.Err()
}
