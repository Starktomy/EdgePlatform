package authorization

import (
	"context"
	"database/sql"
	"slices"
)

// StaffRole is the minimum platform grant for an operation on the staff site.
// A superadmin inherits these permissions without creating additional grants.
type StaffRole string

const (
	Superadmin StaffRole = "superadmin"
	Machine    StaffRole = "machine"
	Catalog    StaffRole = "catalog"
	Finance    StaffRole = "finance"
	Customers  StaffRole = "customers"
	Support    StaffRole = "support"
	Proxy      StaffRole = "proxy"
	CDN        StaffRole = "cdn"
	Network    StaffRole = "network"
)

func (role StaffRole) Valid() bool {
	switch role {
	case Superadmin, Machine, Catalog, Finance, Customers, Support, Proxy, CDN, Network:
		return true
	}
	return false
}

// Allows accepts only current global grants from an authenticated staff session.
// The legacy ops grant remains an alias for support alone.
func (role StaffRole) Allows(grants []string) bool {
	return role.Valid() && (slices.Contains(grants, string(Superadmin)) ||
		slices.Contains(grants, string(role)) || role == Support && slices.Contains(grants, "ops"))
}

// Check revalidates the actor and grant inside the business transaction.
// It returns sql.ErrNoRows on denial so callers can keep their domain errors.
func (role StaffRole) Check(ctx context.Context, tx *sql.Tx, actor string, lock bool) error {
	if !role.Valid() || len(actor) != 32 {
		return sql.ErrNoRows
	}
	query := `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id AND i.audience=r.audience
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND i.state='active'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))
 AND (BINARY r.role_key IN (?, 'superadmin') OR (? AND BINARY r.role_key='ops')) LIMIT 1`
	if lock {
		query += " FOR UPDATE"
	}
	var ok int
	return tx.QueryRowContext(ctx, query, actor, string(role), role == Support).Scan(&ok)
}
