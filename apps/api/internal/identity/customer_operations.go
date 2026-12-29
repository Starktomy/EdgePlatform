package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/lifecycle"
)

var (
	ErrCustomerMissing   = errors.New("customer not found")
	ErrCustomerForbidden = errors.New("customer management denied")
	ErrStaleProfile      = errors.New("customer version mismatch")
)

type CustomerAccount struct {
	ID             string           `json:"id"`
	Email          string           `json:"email"`
	Name           string           `json:"name"`
	Locale         string           `json:"locale"`
	State          string           `json:"state"`
	Revision       uint64           `json:"revision,string"`
	CreatedAt      time.Time        `json:"created_at"`
	SuspendedUntil *time.Time       `json:"suspended_until,omitempty"`
	ActiveSessions int              `json:"active_sessions"`
	RecentActions  []CustomerAction `json:"recent_actions,omitempty"`
}

type CustomerAction struct {
	Action     string     `json:"action"`
	Actor      string     `json:"actor"`
	Reason     string     `json:"reason,omitempty"`
	OccurredAt time.Time  `json:"occurred_at"`
	Until      *time.Time `json:"until,omitempty"`
}

type ProfilePatch struct {
	Name   *string `json:"name"`
	Locale *string `json:"locale"`
}

type AccountChange struct {
	Action   string
	Reason   string
	Until    *time.Time
	Profile  ProfilePatch
	Revision uint64
}

func validLabel(v string, limit int) bool {
	return v != "" && v == strings.TrimSpace(v) && utf8.ValidString(v) && utf8.RuneCountInString(v) <= limit &&
		!strings.ContainsFunc(v, unicode.IsControl)
}

func (c AccountChange) valid() bool {
	if c.Revision == 0 {
		return false
	}
	if c.Action == "profile" {
		p := c.Profile
		return c.Until == nil && c.Reason == "" && (p.Name != nil || p.Locale != nil) &&
			(p.Name == nil || validLabel(*p.Name, 96)) &&
			(p.Locale == nil || *p.Locale == "zh-CN" || *p.Locale == "en")
	}
	if c.Profile != (ProfilePatch{}) || !validLabel(c.Reason, 256) {
		return false
	}
	switch c.Action {
	case "suspend":
		return c.Until == nil || c.Until.Year() >= 1000 && c.Until.Year() <= 9999
	case "resume", "revoke_sessions":
		return c.Until == nil
	}
	return false
}

func customerOperator(ctx context.Context, tx *sql.Tx, actor []byte, lock bool) error {
	query := `SELECT 1 FROM identities i JOIN staff_roles r ON r.identity_id=i.id AND r.audience=i.audience
 WHERE i.id=? AND i.audience='staff' AND i.state='active' AND r.role_key='customers'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))`
	if lock {
		query += " FOR UPDATE"
	}
	var ok int
	err := tx.QueryRowContext(ctx, query, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCustomerForbidden
	}
	return err
}

const selectAccount = `SELECT LOWER(HEX(i.id)),i.email_key,COALESCE(i.display_name,''),i.locale,i.state,i.profile_version,
 i.created_at,i.suspended_until,(SELECT COUNT(*) FROM login_sessions l WHERE l.identity_id=i.id
 AND l.audience='customer' AND l.auth_epoch=i.auth_epoch AND l.revoked_at IS NULL AND l.expires_at>UTC_TIMESTAMP(6))
 FROM identities i WHERE i.audience='customer'`

func readCustomer(row interface{ Scan(...any) error }) (CustomerAccount, error) {
	var item CustomerAccount
	err := row.Scan(&item.ID, &item.Email, &item.Name, &item.Locale, &item.State, &item.Revision, &item.CreatedAt, &item.SuspendedUntil, &item.ActiveSessions)
	if item.Name == "" {
		item.Name, _, _ = strings.Cut(item.Email, "@")
	}
	return item, err
}

func (s *Service) Customers(ctx context.Context, actor, search, after string, limit int) ([]CustomerAccount, error) {
	id, err := parseID(actor)
	if err != nil || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	query := selectAccount
	var args []any
	if after != "" {
		cursor, err := parseID(after)
		if err != nil {
			return nil, err
		}
		query += " AND i.id>?"
		args = append(args, cursor)
	}
	if search != "" {
		if target, err := parseID(search); err == nil {
			query += " AND i.id=?"
			args = append(args, target)
		} else {
			email, err := normalizeEmail(search)
			if err != nil {
				return nil, err
			}
			query += " AND i.email_key=?"
			args = append(args, email)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = customerOperator(ctx, tx, id, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY i.id LIMIT ?", append(args, limit+1)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CustomerAccount, 0, limit+1)
	for rows.Next() {
		item, err := readCustomer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) CustomerDetail(ctx context.Context, actor, target string) (CustomerAccount, error) {
	id, err := parseID(actor)
	if err != nil {
		return CustomerAccount{}, err
	}
	account, err := parseID(target)
	if err != nil {
		return CustomerAccount{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CustomerAccount{}, err
	}
	defer tx.Rollback()
	if err = customerOperator(ctx, tx, id, false); err != nil {
		return CustomerAccount{}, err
	}
	item, err := readCustomer(tx.QueryRowContext(ctx, selectAccount+" AND i.id=?", account))
	if errors.Is(err, sql.ErrNoRows) {
		return CustomerAccount{}, ErrCustomerMissing
	}
	if err != nil {
		return CustomerAccount{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT action,LOWER(HEX(actor_id)),reason,occurred_at,suspended_until
 FROM customer_actions WHERE customer_id=? ORDER BY occurred_at DESC,id DESC LIMIT 20`, account)
	if err != nil {
		return CustomerAccount{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var event CustomerAction
		if err = rows.Scan(&event.Action, &event.Actor, &event.Reason, &event.OccurredAt, &event.Until); err != nil {
			return CustomerAccount{}, err
		}
		item.RecentActions = append(item.RecentActions, event)
	}
	return item, rows.Err()
}

// Only the profile fields may be changed by the customer. Every other operation
// rechecks the staff grant under lock, even on replay of an idempotency key.
func (s *Service) UpdateCustomer(ctx context.Context, actor, target, key string, change AccountChange) error {
	id, err := parseID(actor)
	if err != nil || !change.valid() || len(key) < 1 || len(key) > 96 {
		return ErrInvalid
	}
	account, err := parseID(target)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(change)
	if err != nil {
		return ErrInvalid
	}
	digest := sha256.Sum256(append(account, encoded...))
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	self := actor == target
	if self {
		if change.Action != "profile" {
			return ErrCustomerForbidden
		}
	} else if err = customerOperator(ctx, tx, id, true); err != nil {
		return err
	}
	var state string
	var version uint64
	var now time.Time
	var until *time.Time
	err = tx.QueryRowContext(ctx, `SELECT state,profile_version,UTC_TIMESTAMP(6),suspended_until FROM identities
 WHERE id=? AND audience='customer' FOR UPDATE`, account).Scan(&state, &version, &now, &until)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCustomerMissing
	}
	if err != nil {
		return err
	}
	if self && state != "active" {
		return ErrCustomerForbidden
	}
	var prior []byte
	err = tx.QueryRowContext(ctx, "SELECT request_digest FROM customer_actions WHERE actor_id=? AND client_key=?", id, key).Scan(&prior)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) {
			return ErrConflict
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if change.Revision != version {
		return ErrStaleProfile
	}
	if change.Action == "profile" {
		_, err = tx.ExecContext(ctx, `UPDATE identities SET display_name=COALESCE(?,display_name),
 locale=COALESCE(?,locale),profile_version=profile_version+1 WHERE id=?`, change.Profile.Name, change.Profile.Locale, account)
	} else {
		next := state
		switch change.Action {
		case "suspend", "resume":
			next = "active"
			if change.Action == "suspend" {
				next = "suspended"
			}
			if !lifecycle.Allowed("identities", state, next) || (state != "active" && state != "suspended") {
				return ErrConflict
			}
			if change.Until != nil && !change.Until.After(now) {
				return ErrInvalid
			}
			until = change.Until
		case "revoke_sessions":
			if state != "active" && state != "suspended" {
				return ErrConflict
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE identities SET suspended_until=?,state=?,auth_epoch=auth_epoch+1,
 profile_version=profile_version+1 WHERE id=?`, until, next, account)
		if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE login_sessions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE identity_id=? AND audience='customer' AND revoked_at IS NULL`, account)
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO customer_actions
 (id,actor_id,customer_id,client_key,request_digest,action,reason,occurred_at,suspended_until)
 VALUES(?,?,?,?,?,?,?,UTC_TIMESTAMP(6),?)`, randomBytes(16), id, account, key, digest[:], change.Action, change.Reason, change.Until)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) expireSuspensions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE identities SET suspended_until=NULL,state='active',
 auth_epoch=auth_epoch+1,profile_version=profile_version+1 WHERE audience='customer'
 AND state='suspended' AND suspended_until<=UTC_TIMESTAMP(6)
 ORDER BY suspended_until,id LIMIT 100`)
	return err
}

func (s *Service) RunSuspensionExpiry(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.expireSuspensions(call)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("Customer suspension expiry delayed (%T)", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
