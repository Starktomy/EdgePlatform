package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type paidEvent struct {
	id, order, payment string
}

const pendingPayment = ` FROM event_outbox WHERE destination='fulfillment' AND event_type='order.paid' AND seq=1
 AND delivered_at IS NULL AND due_at<=UTC_TIMESTAMP(6)
 AND (claim_until IS NULL OR claim_until<=UTC_TIMESTAMP(6))`

// FulfillNext processes at most one local order.paid event. The bool indicates
// whether a row was claimed, even if processing failed. Renewals update the
// desired proxy revisions transactionally. Devices are never contacted here.
func (s *Service) FulfillNext(ctx context.Context) (bool, error) {
	// Avoid opening and rolling back transactions four times per second on
	// each idle replica. The claim below still rechecks eligibility under lock.
	var due bool
	if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1"+pendingPayment+")").Scan(&due); err != nil || !due {
		return false, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var ev paidEvent
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(event_id)), LOWER(HEX(aggregate_id)), payload_ref
`+pendingPayment+`
 ORDER BY due_at,event_id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&ev.id, &ev.order, &ev.payment)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	// Keep the outbox lock across rollback so another worker cannot race the
	// retry schedule. A crash at any point rolls back the whole transaction.
	if _, err = tx.ExecContext(ctx, "SAVEPOINT before_fulfillment"); err != nil {
		return true, err
	}
	err = ev.apply(ctx, tx)
	if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE event_outbox
 SET delivered_at=UTC_TIMESTAMP(6),attempts=LEAST(attempts+1,4294967295),claimed_by=NULL,claim_until=NULL
 WHERE event_id=UNHEX(?)`, ev.id)
	}
	if err != nil {
		if _, rollbackErr := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT before_fulfillment"); rollbackErr != nil {
			return true, errors.Join(err, rollbackErr)
		}
		// Delay poison events without blocking later orders. Back off from
		// five seconds to five minutes using the database clock.
		if _, retryErr := tx.ExecContext(ctx, `UPDATE event_outbox
 SET due_at=TIMESTAMPADD(SECOND,LEAST(300,5 << LEAST(attempts,6)),UTC_TIMESTAMP(6)),
 attempts=LEAST(attempts+1,4294967295),claimed_by=NULL,claim_until=NULL WHERE event_id=UNHEX(?)`, ev.id); retryErr != nil {
			return true, errors.Join(err, retryErr)
		}
		return true, errors.Join(fmt.Errorf("fulfillment event %s: %w", ev.id, err), tx.Commit())
	}
	return true, tx.Commit()
}

func (ev paidEvent) apply(ctx context.Context, tx *sql.Tx) error {
	if !validID(ev.payment) {
		return ErrConflict
	}
	// All replicas consume the same source. Bind the inbox entry to the
	// complete envelope so a reused event ID cannot switch orders or payments.
	source := sha256.Sum256([]byte("edge/commerce/fulfillment"))
	digest := sha256.Sum256([]byte("order.paid/1/" + ev.id + "/" + ev.order + "/" + ev.payment))
	var prior []byte
	err := tx.QueryRowContext(ctx, `SELECT digest FROM event_inbox
 WHERE source_id=? AND event_id=UNHEX(?) FOR UPDATE`, source[:16], ev.id).Scan(&prior)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	var org, project, until string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(o.org_id)),LOWER(HEX(o.project_id)),
 CAST(DATE_ADD(j.posted_at,INTERVAL 1 MONTH) AS CHAR)
 FROM orders o
 JOIN payments p ON p.id=UNHEX(?) AND p.order_id=o.id AND p.state='booked'
 AND p.currency=o.currency AND p.amount_minor=o.amount_minor
 JOIN journal_entries j ON j.org_id=o.org_id AND j.currency=o.currency
 AND j.reason='payment.booked' AND j.source_key=?
 WHERE o.id=UNHEX(?) AND o.state='paid' AND o.currency='CNY' AND o.amount_minor>0
 AND NOT EXISTS(SELECT 1 FROM refunds r WHERE r.payment_id=p.id AND r.state IN ('submitted','review','settled')) FOR UPDATE`,
		ev.payment, ev.payment, ev.order).Scan(&org, &project, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	units, grants, err := checkPurchasedItems(ctx, tx, ev.order)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO event_inbox(source_id,event_id,digest,accepted_at)
 VALUES(?,UNHEX(?),?,UTC_TIMESTAMP(6))`, source[:16], ev.id, digest[:]); err != nil {
		return err
	}
	if err = ev.deliver(ctx, tx, project, until, units, grants); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),'worker:fulfillment','order.completed',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), org, ev.order, ev.id, digest[:])
	return err
}

// Apply each lifecycle edge explicitly. Set-based writes keep the number of
// database round trips independent of the number of units in the order.
// Drive UPDATEs from the order's items via the indexed joins. An optimizer
// scan of the target table can lock other workers' uncommitted inserts.
func (ev paidEvent) deliver(ctx context.Context, tx *sql.Tx, project, until string, units, grants int64) error {
	const scope = " WHERE i.project_id=UNHEX(?) AND i.order_id=UNHEX(?)"
	const order = "UPDATE orders SET state=? WHERE project_id=UNHEX(?) AND id=UNHEX(?) AND state=?"
	var renewals int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(action_key='renew'),0) FROM order_items i`+scope,
		project, ev.order).Scan(&renewals); err != nil {
		return err
	}
	if renewals > 0 {
		if renewals != units {
			return ErrConflict
		}
		return ev.deliverRenewals(ctx, tx, project, ev.order, units)
	}
	const fulfillment = `UPDATE order_items i STRAIGHT_JOIN fulfillments f FORCE INDEX (item_id) ON i.id=f.item_id
 SET f.state=?` + scope + " AND f.state=?"
	for _, step := range []struct {
		table, from, to string
		count           int64
		query           string
	}{
		{"orders", "paid", "fulfilling", 1, order},
		{"contracts", "", "pending", units, `INSERT INTO contracts
 (id,project_id,original_item,plan_version,state,valid_until)
 SELECT RANDOM_BYTES(16),i.project_id,i.id,i.plan_version,?,? FROM order_items i` + scope},
		{"entitlements", "", "pending", grants, `INSERT INTO entitlements
 (id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 SELECT RANDOM_BYTES(16),i.project_id,c.id,c.plan_version,p.line_no,p.kind,1,?
 FROM order_items i JOIN contracts c ON c.original_item=i.id JOIN plan_items p ON p.plan_version=c.plan_version` + scope},
		{"fulfillments", "", "queued", grants, `INSERT INTO fulfillments
 (id,project_id,item_id,entitlement_id,state)
 SELECT RANDOM_BYTES(16),i.project_id,i.id,e.id,? FROM order_items i
 JOIN contracts c ON c.original_item=i.id JOIN entitlements e ON e.contract_id=c.id` + scope},
		{"fulfillments", "queued", "applying", grants, fulfillment},
		{"contracts", "pending", "active", units, `UPDATE order_items i STRAIGHT_JOIN contracts c FORCE INDEX (original_item) ON i.id=c.original_item
 SET c.state=?` + scope + " AND c.state=?"},
		{"entitlements", "pending", "active", grants, `UPDATE order_items i
 STRAIGHT_JOIN contracts c FORCE INDEX (original_item) ON i.id=c.original_item STRAIGHT_JOIN entitlements e FORCE INDEX (contract_id) ON c.id=e.contract_id
 SET e.state=?` + scope + " AND e.state=?"},
		{"fulfillments", "applying", "ready", grants, fulfillment},
		{"orders", "fulfilling", "completed", 1, order},
	} {
		if !lifecycle.Allowed(step.table, step.from, step.to) {
			return ErrConflict
		}
		args := []any{step.to, project, ev.order}
		if step.from != "" {
			args = append(args, step.from)
		} else if step.table == "contracts" {
			args = []any{step.to, until, project, ev.order}
		}
		res, err := tx.ExecContext(ctx, step.query, args...)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != step.count {
			return ErrConflict
		}
	}
	return nil
}

func (ev paidEvent) deliverRenewals(ctx context.Context, tx *sql.Tx, project, order string, units int64) error {
	if !lifecycle.Allowed("orders", "paid", "fulfilling") || !lifecycle.Allowed("orders", "fulfilling", "completed") {
		return ErrConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE orders SET state='fulfilling'
 WHERE project_id=UNHEX(?) AND id=UNHEX(?) AND state='paid'`, project, order)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `SELECT cc.id,cc.contract_id,c.state,
 TIMESTAMPDIFF(MICROSECOND,GREATEST(c.valid_until,UTC_TIMESTAMP(6)),DATE_ADD(GREATEST(c.valid_until,UTC_TIMESTAMP(6)),INTERVAL 1 MONTH))
 FROM contract_changes cc JOIN order_items i ON i.id=cc.item_id AND i.project_id=cc.project_id
 JOIN contracts c ON c.id=cc.contract_id AND c.project_id=i.project_id
 WHERE i.project_id=UNHEX(?) AND i.order_id=UNHEX(?) AND i.action_key='renew' FOR UPDATE`, project, order)
	if err != nil {
		return err
	}
	type renewal struct {
		change, contract []byte
		state            string
		extension        int64
	}
	var items []renewal
	for rows.Next() {
		var item renewal
		if err = rows.Scan(&item.change, &item.contract, &item.state, &item.extension); err != nil {
			rows.Close()
			return err
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if int64(len(items)) != units {
		return ErrConflict
	}
	for _, item := range items {
		if item.state != "active" || item.extension <= 0 {
			return ErrConflict
		}
		result, err = tx.ExecContext(ctx, `UPDATE contracts SET valid_until=DATE_ADD(GREATEST(valid_until,UTC_TIMESTAMP(6)),INTERVAL 1 MONTH)
 WHERE id=? AND project_id=UNHEX(?) AND state='active'`, item.contract, project)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `UPDATE entitlements SET state='active',revision=revision+1
 WHERE contract_id=? AND project_id=UNHEX(?) AND state='suspended'`, item.contract, project); err != nil {
			return err
		}
		// Reschedule the next charge for manual and automatic extensions alike.
		if _, err = tx.ExecContext(ctx, `UPDATE renewal_mandates rm JOIN contracts c ON c.id=rm.contract_id
 SET rm.next_due_at=DATE_SUB(c.valid_until,INTERVAL 3 DAY),rm.retry_at=NULL
 WHERE rm.contract_id=? AND rm.revoked_at IS NULL`, item.contract); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE contract_changes SET effective_at=UTC_TIMESTAMP(6),extended_microseconds=?,
 after_digest=UNHEX(SHA2(CONCAT('renewed/',LOWER(HEX(id))),256)) WHERE id=?`, item.extension, item.change); err != nil {
			return err
		}
	}
	if err := syncProxyTerms(ctx, tx, order); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, `UPDATE orders SET state='completed'
 WHERE project_id=UNHEX(?) AND id=UNHEX(?) AND state='fulfilling'`, project, order)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	return nil
}
