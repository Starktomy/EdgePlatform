package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"

	"edge.local/platform/apps/api/internal/lifecycle"
)

func (s *Service) Place(ctx context.Context, userID, orgID, key, quoteID string) (string, error) {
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
		items[i] = QuoteItem{PriceID: l.PriceID, Quantity: l.Quantity}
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
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),?,'new')`)
	if e != nil {
		return "", e
	}
	defer stmt.Close()
	for _, l := range snap.Lines {
		for range l.Quantity {
			if _, e := stmt.ExecContext(ctx, newID(), id, snap.ProjectID, l.PlanVersion, l.Unit); e != nil {
				return "", e
			}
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

const selectOrders = `SELECT LOWER(HEX(id)),state,currency,amount_minor,LOWER(HEX(project_id)) FROM orders`

func scanOrder(row interface{ Scan(...any) error }) (Order, error) {
	var o Order
	e := row.Scan(&o.ID, &o.State, &o.Currency, &o.AmountMinor, &o.ProjectID)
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
