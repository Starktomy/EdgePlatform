package commerce

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

type Contract struct {
	PlanName           string `json:"plan_name"`
	ID                 string `json:"id"`
	ProjectID          string `json:"project_id"`
	OrderID            string `json:"order_id"`
	PlanVersion        string `json:"plan_version"`
	State              string `json:"state"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	AutoRenew          bool   `json:"auto_renew"`
	PriceID            string `json:"price_id,omitempty"`
	RenewalAmountMinor string `json:"renewal_amount_minor,omitempty"`
}

type Right struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	ContractID string `json:"contract_id"`
	ValidUntil string `json:"valid_until,omitempty"`
}

type Transaction struct {
	ID            string `json:"id"`
	OrderID       string `json:"order_id"`
	Currency      string `json:"currency"`
	AmountMinor   string `json:"amount_minor"`
	PostedAt      string `json:"posted_at"`
	State         string `json:"state"`
	RefundedMinor string `json:"refunded_minor"`
	NetMinor      string `json:"net_minor"`
}

type PaymentRecord = Transaction

func collectRows[T any](rows *sql.Rows, err error, columns func(*T) []any) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]T, 0)
	for rows.Next() {
		var item T
		if err := rows.Scan(columns(&item)...); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// These queries use UTC DATETIME columns and return one extra row for pagination.
// Each contract comes from a line belonging to the same project as the order.
func (s *Service) ContractsPage(ctx context.Context, userID, orgID, after string, limit int) ([]Contract, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(c.id)),LOWER(HEX(c.project_id)),LOWER(HEX(o.id)),LOWER(HEX(c.plan_version)),product.name,
 CASE WHEN c.state='active' AND c.valid_until<=UTC_TIMESTAMP(6) THEN 'expired' ELSE c.state END,
 COALESCE(DATE_FORMAT(c.valid_until,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 EXISTS(SELECT 1 FROM renewal_mandates rm WHERE rm.contract_id=c.id AND rm.revoked_at IS NULL),
 COALESCE(LOWER(HEX(pr.id)),''),COALESCE(CAST(pr.amount_minor AS CHAR),'')
 FROM contracts c JOIN order_items i ON i.id=c.original_item AND i.project_id=c.project_id
 JOIN orders o ON o.id=i.order_id AND o.project_id=i.project_id
 JOIN plan_versions v ON v.id=c.plan_version JOIN products product ON product.id=v.product_id
 LEFT JOIN prices pr ON pr.plan_version=c.plan_version AND pr.period_key='month' AND pr.currency='CNY'
 WHERE o.org_id=UNHEX(?) AND (?='' OR c.id>UNHEX(?)) ORDER BY c.id LIMIT ?`, orgID, after, after, limit+1)
	return collectRows(rows, err, func(c *Contract) []any {
		return []any{&c.ID, &c.ProjectID, &c.OrderID, &c.PlanVersion, &c.PlanName, &c.State, &c.ExpiresAt, &c.AutoRenew, &c.PriceID, &c.RenewalAmountMinor}
	})
}

// Resolve permission through the project's actual parent. A project role never
// grants access to other projects or to an organization's financial statements.
func (s *Service) RightsPage(ctx context.Context, userID, projectID, after string, limit int) ([]Right, error) {
	if !validID(projectID) || !validID(userID) || !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var role string
	var projectRole bool
	err = tx.QueryRowContext(ctx, `SELECT m.role_key, EXISTS (
 SELECT 1 FROM project_roles r WHERE r.project_id=p.id AND r.org_id=p.org_id AND r.user_id=m.user_id)
 FROM projects p JOIN memberships m ON m.org_id=p.org_id
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE p.id=UNHEX(?) AND m.user_id=UNHEX(?) AND m.audience='customer' AND i.state='active'`, projectID, userID).Scan(&role, &projectRole)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !canBill(role) && !projectRole {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.id)),e.kind,
 CASE WHEN e.state='active' AND c.valid_until<=UTC_TIMESTAMP(6) THEN 'expired' ELSE e.state END,
 LOWER(HEX(e.contract_id)),COALESCE(DATE_FORMAT(c.valid_until,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.project_id=UNHEX(?) AND (?='' OR e.id>UNHEX(?)) ORDER BY e.id LIMIT ?`, projectID, after, after, limit+1)
	return collectRows(rows, err, func(v *Right) []any { return []any{&v.ID, &v.Kind, &v.State, &v.ContractID, &v.ValidUntil} })
}

// Show a positive receipt exactly once per booked payment, never the debit and
// credit legs separately. The journal and payment identifiers are distinct.
const bookedReceipts = `,LOWER(HEX(p.order_id)),p.currency,p.amount_minor,
 DATE_FORMAT(j.posted_at,'%Y-%m-%dT%H:%i:%s.%fZ'),p.state,
 COALESCE((SELECT SUM(r.amount_minor) FROM refunds r WHERE r.payment_id=p.id AND r.state='settled'),0)
 FROM payments p JOIN orders o ON p.order_id=o.id
 JOIN journal_entries j ON j.org_id=o.org_id AND j.currency=p.currency
 AND j.reason='payment.booked' AND j.source_key=LOWER(HEX(p.id)) WHERE `

func collectReceipts(rows *sql.Rows, err error) ([]Transaction, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Transaction, 0)
	for rows.Next() {
		var v Transaction
		var gross, refunded uint64
		if err := rows.Scan(&v.ID, &v.OrderID, &v.Currency, &gross, &v.PostedAt, &v.State, &refunded); err != nil {
			return nil, err
		}
		if refunded > gross {
			return nil, ErrConflict
		}
		v.AmountMinor = strconv.FormatUint(gross, 10)
		v.RefundedMinor = strconv.FormatUint(refunded, 10)
		v.NetMinor = strconv.FormatUint(gross-refunded, 10)
		result = append(result, v)
	}
	return result, rows.Err()
}

func (s *Service) TransactionsPage(ctx context.Context, userID, orgID, after string, limit int) ([]Transaction, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	return collectReceipts(tx.QueryContext(ctx, `SELECT LOWER(HEX(j.id))`+bookedReceipts+
		`o.org_id=UNHEX(?) AND (?='' OR j.id>UNHEX(?)) ORDER BY j.id LIMIT ?`, orgID, after, after, limit+1))
}

// The staff endpoint must check the platform finance grant before calling this.
func (s *Service) AdminPaymentsPage(ctx context.Context, after string, limit int) ([]PaymentRecord, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	return collectReceipts(s.db.QueryContext(ctx, `SELECT LOWER(HEX(p.id))`+bookedReceipts+
		`(?='' OR p.id>UNHEX(?)) ORDER BY p.id LIMIT ?`, after, after, limit+1))
}
