package identity

import (
	"database/sql"
	"errors"
	"slices"
	"testing"

	"edge.local/platform/apps/api/internal/authorization"
)

func TestLiveStaffPermissions(t *testing.T) {
	ctx, db := t.Context(), testDB(t)
	const email, password = "admin@example.test", "test-admin-password"
	s := New(db, randomBytes(32), nil)
	check(t, s.CreateSuperadmin(ctx, email, password))
	login, err := s.Login(ctx, staff, email, password)
	check(t, err)
	initial, err := s.Authenticate(ctx, staff, login.Token)
	check(t, err)
	if !slices.Equal(initial.Roles, []string{"superadmin"}) {
		t.Fatalf("expected one explicit grant, got %v", initial.Roles)
	}

	// Keep the same session throughout. Neither the HTTP profile nor the
	// transaction may retain inherited access when the grant changes.
	verify := func(want ...authorization.StaffRole) {
		t.Helper()
		p, err := s.Authenticate(ctx, staff, login.Token)
		check(t, err)
		tx, err := db.BeginTx(ctx, nil)
		check(t, err)
		defer tx.Rollback()
		for _, role := range []authorization.StaffRole{"machine", "proxy", "cdn", "catalog", "finance", "customers", "support", "network", "superadmin", "unknown"} {
			allowed := slices.Contains(want, role)
			if role.Allows(p.Roles) != allowed {
				t.Errorf("grants %v for %s: want %t", p.Roles, role, allowed)
			}
			for _, lock := range []bool{false, true} {
				err := role.Check(ctx, tx, initial.ID, lock)
				if allowed && err != nil || !allowed && !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("grants %v for %s (lock=%t): want %t, got %v", p.Roles, role, lock, allowed, err)
				}
			}
		}
	}
	change := func(query string) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, initial.ID)
		check(t, err)
	}
	verify("machine", "proxy", "cdn", "catalog", "finance", "customers", "support", "network", "superadmin")
	change(`UPDATE staff_roles SET scope_id=UNHEX(REPEAT('11',16)) WHERE identity_id=UNHEX(?)`)
	verify()
	change(`UPDATE staff_roles SET scope_id=UNHEX(REPEAT('00',16)),valid_until=UTC_TIMESTAMP(6) WHERE identity_id=UNHEX(?)`)
	verify()
	change(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(REPEAT('77',16)),UNHEX(?),'staff','machine',UNHEX(REPEAT('00',16)))`)
	verify("machine")
	change(`DELETE FROM staff_roles WHERE role_key='superadmin' AND identity_id=UNHEX(?)`)
	verify("machine")
	change(`UPDATE staff_roles SET role_key='superadmin ' WHERE identity_id=UNHEX(?)`)
	verify()
	change(`UPDATE staff_roles SET role_key='ops' WHERE identity_id=UNHEX(?)`)
	verify("support")
	change(`UPDATE staff_roles SET role_key='superadmin' WHERE identity_id=UNHEX(?)`)
	change(`UPDATE identities SET state='suspended' WHERE id=UNHEX(?)`)
	_, err = s.Authenticate(ctx, staff, login.Token)
	denied(t, err)
	tx, err := db.BeginTx(ctx, nil)
	check(t, err)
	defer tx.Rollback()
	if err := authorization.Machine.Check(ctx, tx, initial.ID, true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("suspended staff grant: %v", err)
	}
}
