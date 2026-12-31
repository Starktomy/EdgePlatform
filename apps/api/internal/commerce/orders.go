package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"edge.local/platform/apps/api/internal/lifecycle"
)

func (s *Service) Place(ctx context.Context, userID, orgID, key, quoteID string) (string, error) {
	return s.place(ctx, userID, orgID, key, quoteID, nil)
}

func (s *Service) place(ctx context.Context, userID, orgID, key, quoteID string, auto *dueRenewal) (string, error) {
	if !validKey(key) || !validID(quoteID) {
		return "", ErrInvalid
	}
	tx, _, e := s.begin(ctx, userID, orgID, true, true)
	if e != nil {
		return "", e
	}
	defer tx.Rollback()

	// The order index is per organization. Scope the client key to its actor as
	// well, so two authorized users may generate identical local keys safely.
	scoped := sha256.Sum256([]byte("order.place/" + userID + "/" + key))
	if auto != nil {
		scoped = sha256.Sum256([]byte("order.automatic/" + auto.id + "/" + auto.due))
	}
	digest := sha256.Sum256([]byte(quoteID))
	var id string
	var stored []byte
	e = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),request_digest FROM orders
 WHERE org_id=UNHEX(?) AND request_key=? FOR UPDATE`, orgID, scoped[:]).Scan(&id, &stored)
	if e == nil {
		if !bytes.Equal(stored, digest[:]) {
			return "", ErrConflict
		}
		return id, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}

	q, snap, raw, e := loadQuote(ctx, tx, userID, orgID, quoteID)
	if e != nil {
		return "", e
	}
	var exists int
	e = tx.QueryRowContext(ctx, `SELECT 1 FROM orders WHERE quote_id=UNHEX(?) FOR UPDATE`, quoteID).Scan(&exists)
	if e == nil {
		return "", ErrConflict
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	items := make([]QuoteItem, len(snap.Lines))
	for i, l := range snap.Lines {
		items[i] = QuoteItem{PriceID: l.PriceID, Quantity: l.Quantity, ContractID: l.ContractID}
	}
	if !validItems(items) {
		return "", ErrConflict
	}
	fresh, e := fetchLines(ctx, tx, items)
	if errors.Is(e, ErrNotFound) {
		return "", ErrExpired
	}
	if e != nil {
		return "", e
	}
	if !slices.Equal(snap.Lines, fresh) {
		return "", ErrExpired
	}

	if !lifecycle.Allowed("orders", "", "pending") {
		return "", ErrConflict
	}
	id = newID()
	result, e := tx.ExecContext(ctx, `INSERT INTO orders
 (id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote,quote_id)
 SELECT UNHEX(?),org_id,project_id,?,?,'pending',amount_minor,currency,?,id
 FROM quotes WHERE id=UNHEX(?) AND expires_at>UTC_TIMESTAMP(6)`, id, scoped[:], digest[:], raw, q.ID)
	if e != nil {
		return "", e
	}
	if n, e := result.RowsAffected(); e != nil {
		return "", e
	} else if n != 1 {
		return "", ErrExpired
	}
	// Each unit will acquire its own contract and independent fulfillment state.
	stmt, e := tx.PrepareContext(ctx, `INSERT INTO order_items
 (id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),?,?)`)
	if e != nil {
		return "", e
	}
	defer stmt.Close()
	for _, l := range snap.Lines {
		action := "new"
		if l.ContractID != "" {
			action = "renew"
			// Serialize competing quotes on an existing row even under READ COMMITTED.
			var existing int
			e = tx.QueryRowContext(ctx, `SELECT 1 FROM contracts
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND plan_version=UNHEX(?)
 AND state='active' AND valid_until>UTC_TIMESTAMP(6) FOR UPDATE`, l.ContractID, snap.ProjectID, l.PlanVersion).Scan(&existing)
			if errors.Is(e, sql.ErrNoRows) {
				return "", ErrConflict
			}
			if e != nil {
				return "", e
			}
			// Both paths serialize on the contract. A locking read on the
			// payment here would invert the submission lock order.
			var refundInFlight bool
			e = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM contracts c JOIN order_items i ON i.id=c.original_item
 JOIN payments p ON p.order_id=i.order_id JOIN refunds r ON r.payment_id=p.id
 WHERE c.id=UNHEX(?) AND r.state IN ('submitted','review'))
 OR EXISTS(SELECT 1 FROM contract_changes cc JOIN order_items i ON i.id=cc.item_id
 JOIN payments p ON p.order_id=i.order_id JOIN refunds r ON r.payment_id=p.id
 WHERE cc.contract_id=UNHEX(?) AND r.state IN ('submitted','review'))`, l.ContractID, l.ContractID).Scan(&refundInFlight)
			if e != nil {
				return "", e
			}
			if refundInFlight {
				return "", ErrConflict
			}
			e = tx.QueryRowContext(ctx, `SELECT 1 FROM contract_changes cc JOIN order_items i ON i.id=cc.item_id
 JOIN orders o ON o.id=i.order_id WHERE cc.contract_id=UNHEX(?) AND o.state IN ('pending','paid','fulfilling') LIMIT 1 FOR UPDATE`,
				l.ContractID).Scan(&existing)
			if e == nil {
				return "", ErrConflict
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return "", e
			}
		}
		for range l.Quantity {
			itemID := newID()
			if _, e := stmt.ExecContext(ctx, itemID, id, snap.ProjectID, l.PlanVersion, l.Unit, action); e != nil {
				return "", e
			}
			if l.ContractID != "" {
				before := sha256.Sum256([]byte("renew-before/" + l.ContractID))
				after := sha256.Sum256([]byte("renew-after/" + l.ContractID + "/" + l.PriceID + "/" + l.Contents))
				if _, e = tx.ExecContext(ctx, `INSERT INTO contract_changes
 (id,contract_id,item_id,action_key,effective_at,before_digest,after_digest,project_id)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'renew',UTC_TIMESTAMP(6),?,?,UNHEX(?))`,
					newID(), l.ContractID, itemID, before[:], after[:], snap.ProjectID); e != nil {
					return "", e
				}
			}
		}
	}
	if auto != nil {
		if err := auto.bindOrder(ctx, tx, id, q, snap); err != nil {
			return "", err
		}
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'order.placed',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), orgID, userID, id, auditRequestID(ctx), digest[:])
	if e != nil {
		return "", e
	}
	if e := tx.Commit(); e != nil {
		return "", e
	}
	return id, nil
}

// The customer cannot open a hosted checkout for a background renewal or
// replace a timed-out external attempt that might still be settled.
const selectOrders = `SELECT LOWER(HEX(id)),state,currency,amount_minor,LOWER(HEX(project_id)),
 state='pending' AND (renewal_mandate_id IS NOT NULL OR EXISTS (
 SELECT 1 FROM payment_attempts a JOIN payment_channels ch ON ch.id=a.merchant_id
 WHERE a.order_id=orders.id AND a.state='pending' AND ch.method='stripe'
 AND a.expires_at<=UTC_TIMESTAMP(6))) FROM orders`

func scanOrder(row interface{ Scan(...any) error }) (Order, error) {
	var o Order
	e := row.Scan(&o.ID, &o.State, &o.Currency, &o.AmountMinor, &o.ProjectID, &o.PaymentPending)
	if errors.Is(e, sql.ErrNoRows) {
		return Order{}, ErrNotFound
	}
	return o, e
}
func scanOrders(rows *sql.Rows, e error) ([]Order, error) {
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := make([]Order, 0)
	for rows.Next() {
		o, e := scanOrder(rows)
		if e != nil {
			return nil, e
		}
		result = append(result, o)
	}
	return result, rows.Err()
}

// OrdersPage returns up to limit+1 orders, including the lookahead row used by
// the API to decide whether to sign a cursor for the last visible order.
func (s *Service) OrdersPage(ctx context.Context, userID, orgID, afterID string, limit int) ([]Order, error) {
	if !validPage(afterID, limit) {
		return nil, ErrInvalid
	}
	tx, _, e := s.begin(ctx, userID, orgID, false, true)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	q := selectOrders + " WHERE org_id=UNHEX(?)"
	if afterID == "" {
		return scanOrders(tx.QueryContext(ctx, q+" ORDER BY id LIMIT ?", orgID, limit+1))
	}
	return scanOrders(tx.QueryContext(ctx, q+" AND id>UNHEX(?) ORDER BY id LIMIT ?", orgID, afterID, limit+1))
}

func validPage(afterID string, limit int) bool {
	return limit >= 1 && limit <= 100 && (afterID == "" || validID(afterID))
}

func (s *Service) Detail(ctx context.Context, userID, orgID, orderID string) (Order, error) {
	if !validID(orderID) {
		return Order{}, ErrInvalid
	}
	tx, _, e := s.begin(ctx, userID, orgID, false, true)
	if e != nil {
		return Order{}, e
	}
	defer tx.Rollback()
	return scanOrder(tx.QueryRowContext(ctx, selectOrders+" WHERE org_id=UNHEX(?) AND id=UNHEX(?)", orgID, orderID))
}

// AdminOrdersPage has the same lookahead rule as OrdersPage. The staff
// listener must verify staff.finance authorization before calling it.
func (s *Service) AdminOrdersPage(ctx context.Context, afterID string, limit int) ([]Order, error) {
	if !validPage(afterID, limit) {
		return nil, ErrInvalid
	}
	if afterID == "" {
		return scanOrders(s.db.QueryContext(ctx, selectOrders+" ORDER BY id LIMIT ?", limit+1))
	}
	return scanOrders(s.db.QueryContext(ctx, selectOrders+" WHERE id>UNHEX(?) ORDER BY id LIMIT ?", afterID, limit+1))
}

// Match the multiset of individual units, not just their grand total. Catalog
// prices and quote expiry no longer apply after checkout.
func checkPurchasedItems(ctx context.Context, tx *sql.Tx, orderID string) (int64, int64, error) {
	var amount uint64
	var project string
	var raw, digest []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(o.project_id)),o.amount_minor,o.quote,q.quote_digest
 FROM orders o JOIN quotes q ON q.id=o.quote_id AND q.org_id=o.org_id AND q.project_id=o.project_id
 AND q.currency=o.currency AND q.amount_minor=o.amount_minor
 WHERE o.id=UNHEX(?) LOCK IN SHARE MODE`, orderID).Scan(&project, &amount, &raw, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrConflict
	}
	if err != nil {
		return 0, 0, err
	}
	var snap snapshot
	if json.Unmarshal(raw, &snap) != nil || snap.ProjectID != project || !validID(snap.Actor) {
		return 0, 0, ErrConflict
	}
	encoded, err := json.Marshal(snap)
	hash := sha256.Sum256(encoded)
	if err != nil || !bytes.Equal(digest, hash[:]) {
		return 0, 0, ErrConflict
	}
	if total, err := sum(snap.Lines); err != nil || total != amount {
		return 0, 0, ErrConflict
	}
	type unit struct {
		version  string
		price    uint64
		contract string
	}
	expected := make(map[unit]int64)
	var units, seen, grants int64
	for _, l := range snap.Lines {
		units += int64(l.Quantity)
		if units > maxUnits || !validID(l.PriceID) || !validID(l.PlanVersion) || l.Period != "month" || l.Unit == 0 {
			return 0, 0, ErrConflict
		}
		if l.ContractID != "" && !validID(l.ContractID) {
			return 0, 0, ErrConflict
		}
		expected[unit{l.PlanVersion, l.Unit, l.ContractID}] += int64(l.Quantity)
	}
	plans, err := planContents(ctx, tx, snap.Lines)
	if err != nil {
		return 0, 0, err
	}
	for _, l := range snap.Lines {
		plan := plans[l.PlanVersion]
		if plan.grants == 0 || plan.digest != l.Contents {
			return 0, 0, ErrConflict
		}
		grants += plan.grants * int64(l.Quantity)
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(i.plan_version)),i.amount_minor,i.action_key,
 COALESCE(LOWER(HEX(cc.contract_id)),'') FROM order_items i
 LEFT JOIN contract_changes cc ON cc.item_id=i.id AND cc.project_id=i.project_id
 WHERE i.project_id=UNHEX(?) AND i.order_id=UNHEX(?) LOCK IN SHARE MODE`, project, orderID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var item unit
		var action string
		if err := rows.Scan(&item.version, &item.price, &action, &item.contract); err != nil {
			return 0, 0, err
		}
		if action == "new" && item.contract != "" || action == "renew" && item.contract == "" ||
			action != "new" && action != "renew" || expected[item] == 0 {
			return 0, 0, ErrConflict
		}
		expected[item]--
		seen++
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if seen != units || units == 0 {
		return 0, 0, ErrConflict
	}
	return units, grants, nil
}
