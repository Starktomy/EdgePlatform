// Package commerce provides tenant-scoped ordering, settlement and fulfillment.
package commerce

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalid        = errors.New("invalid commerce request")
	ErrDenied         = errors.New("commerce action denied")
	ErrConflict       = errors.New("commerce request conflicts with existing state")
	ErrNotFound       = errors.New("commerce resource not found")
	ErrExpired        = errors.New("quote or checkout expired")
	ErrPaymentPending = errors.New("payment awaiting provider confirmation")
)

type Service struct{ db *sql.DB }

func New(db *sql.DB) *Service { return &Service{db: db} }

func (s *Service) Ready() bool { return s != nil && s.db != nil }

type requestIDKey struct{}

// WithRequestID connects audit entries to the HTTP request that created them.
// Calls without a canonical request ID get a fresh ID at write time.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, requestID)
}

func auditRequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	if validID(id) {
		return id
	}
	return newID()
}

type Organization struct {
	RoleKey string `json:"role_key"`
	ID      string `json:"id"`
	Name    string `json:"name"`
}
type Project struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	OrganizationID string `json:"organization_id"`
}
type Plan struct {
	Summary  string   `json:"summary,omitempty"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Revision string   `json:"revision"`
	Products []string `json:"products"`
	Prices   []Price  `json:"prices"`
}
type Price struct {
	ID          string `json:"id"`
	PeriodKey   string `json:"period_key"`
	Currency    string `json:"currency"`
	AmountMinor string `json:"amount_minor"`
}
type QuoteItem struct {
	PriceID    string `json:"price_id"`
	Quantity   uint32 `json:"quantity"`
	ContractID string `json:"contract_id,omitempty"`
}
type QuoteInput struct {
	ProjectID  string      `json:"project_id"`
	Items      []QuoteItem `json:"items"`
	Currency   string      `json:"currency"`
	Coupon     string      `json:"coupon,omitempty"`
	UseBalance bool        `json:"use_balance"`
}
type Quote struct {
	ID          string    `json:"id"`
	ExpiresAt   time.Time `json:"expires_at"`
	AmountMinor string    `json:"amount_minor"`
	Currency    string    `json:"currency"`
	Breakdown   []string  `json:"breakdown"`
}
type Order struct {
	ID             string `json:"id"`
	State          string `json:"state"`
	PaymentPending bool   `json:"payment_pending"`
	Currency       string `json:"currency"`
	AmountMinor    string `json:"amount_minor"`
	ProjectID      string `json:"project_id"`
}

func newID() string {
	var id [16]byte
	rand.Read(id[:])
	return hex.EncodeToString(id[:])
}
func validID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	_, e := hex.DecodeString(id)
	return e == nil
}

func validDirectoryPage(search, after string, limit int) bool {
	return validPage(after, limit) && utf8.ValidString(search) && utf8.RuneCountInString(search) <= 128 && strings.IndexFunc(search, unicode.IsControl) < 0
}

func (s *Service) OrganizationsPage(ctx context.Context, userID, search, after string, limit int) ([]Organization, error) {
	if !validID(userID) || !validDirectoryPage(search, after, limit) {
		return nil, ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, `SELECT LOWER(HEX(o.id)), o.name, m.role_key
 FROM memberships m JOIN organizations o ON m.org_id=o.id
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.user_id=UNHEX(?) AND i.state='active' AND m.audience='customer'
 AND (?='' OR LOCATE(LOWER(?),LOWER(o.name))>0)
 AND (?='' OR (o.name,o.id)>(SELECT a.name,a.id FROM organizations a
 JOIN memberships am ON am.org_id=a.id AND am.audience='customer' AND am.user_id=UNHEX(?) WHERE a.id=UNHEX(?)))
 ORDER BY o.name,o.id LIMIT ?`, userID, search, search, after, userID, after, limit+1)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	orgs := make([]Organization, 0)
	for rows.Next() {
		var o Organization
		if e := rows.Scan(&o.ID, &o.Name, &o.RoleKey); e != nil {
			return nil, e
		}
		orgs = append(orgs, o)
	}
	return orgs, rows.Err()
}

// Serialize writes on the actor's membership. READ COMMITTED avoids locking
// gaps between unrelated, as yet absent, idempotency keys.
func (s *Service) begin(ctx context.Context, userID, orgID string, write, finance bool) (*sql.Tx, string, error) {
	if !validID(userID) || !validID(orgID) {
		return nil, "", ErrInvalid
	}
	var opts *sql.TxOptions
	if write {
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, e := s.db.BeginTx(ctx, opts)
	if e != nil {
		return nil, "", e
	}
	q := `SELECT m.role_key FROM memberships m
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.user_id=UNHEX(?) AND m.org_id=UNHEX(?) AND m.audience='customer' AND i.state='active'`
	if write {
		q += " FOR UPDATE"
	}
	var role string
	e = tx.QueryRowContext(ctx, q, userID, orgID).Scan(&role)
	if errors.Is(e, sql.ErrNoRows) || (e == nil && finance && !canBill(role)) {
		e = ErrDenied
	}
	if e != nil {
		tx.Rollback()
		return nil, "", e
	}
	return tx, role, nil
}

func canBill(role string) bool { return role == "owner" || role == "admin" || role == "finance" }

func (s *Service) ProjectsPage(ctx context.Context, userID, orgID, search, after string, limit int) ([]Project, error) {
	if !validDirectoryPage(search, after, limit) {
		return nil, ErrInvalid
	}
	tx, role, e := s.begin(ctx, userID, orgID, false, false)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	rows, e := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),p.name FROM projects p
 WHERE p.org_id=UNHEX(?) AND (? OR EXISTS (
 SELECT 1 FROM project_roles r WHERE r.project_id=p.id AND r.org_id=p.org_id AND r.user_id=UNHEX(?)))
 AND (?='' OR LOCATE(LOWER(?),LOWER(p.name))>0)
 AND (?='' OR (p.name,p.id)>(SELECT a.name,a.id FROM projects a WHERE a.org_id=UNHEX(?) AND a.id=UNHEX(?)))
 ORDER BY p.name,p.id LIMIT ?`, orgID, canBill(role), userID, search, search, after, orgID, after, limit+1)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	result := make([]Project, 0)
	for rows.Next() {
		p := Project{OrganizationID: orgID}
		if e := rows.Scan(&p.ID, &p.Name); e != nil {
			return nil, e
		}
		result = append(result, p)
	}
	return result, rows.Err()
}
