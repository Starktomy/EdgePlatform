package identity

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"testing"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

// Only set IDENTITY_TEST_DB_SOCKET for a disposable local MariaDB instance.
// This test creates and removes its own random schema.
func testDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("IDENTITY_TEST_DB_SOCKET")
	if socket == "" {
		t.Skip("set IDENTITY_TEST_DB_SOCKET to run isolated MariaDB tests")
	}
	cfg := mysql.NewConfig()
	cfg.ParseTime = true
	cfg.Net = "unix"
	cfg.Addr = socket
	cfg.User = "root"
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	check(t, err)
	t.Cleanup(func() { admin.Close() })
	name := "identity_test_" + hex.EncodeToString(randomBytes(10))
	_, err = admin.Exec("CREATE DATABASE " + name)
	check(t, err)
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName = name
	cfg.MultiStatements = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	check(t, err)
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func denied(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrDenied) {
		t.Errorf("expected denial, got %v", err)
	}
}

func TestIdentityFlow(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	var code string
	s := New(db, randomBytes(32), func(_ context.Context, email, purpose, verification string) error {
		if len(verification) != 6 {
			t.Error("missing verification code")
		}
		code = verification
		return nil
	})
	const email = "demo@example.test"
	const password = "synthetic-test-password"
	id, err := s.Challenge(ctx, email)
	check(t, err)
	_, err = s.Register(ctx, "other@example.test", password, id, code)
	denied(t, err)
	for i := 1; i < maxAttempts; i++ {
		_, err = s.Register(ctx, email, password, id, "bad")
		denied(t, err)
	}
	_, err = s.Register(ctx, email, password, id, code)
	denied(t, err)
	id, err = s.Challenge(ctx, email)
	check(t, err)
	_, err = db.Exec("UPDATE auth_challenges SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", id)
	check(t, err)
	_, err = s.Register(ctx, email, password, id, code)
	denied(t, err)
	id, err = s.Challenge(ctx, email)
	check(t, err)
	_, err = s.VerifyStaff(ctx, id, code)
	denied(t, err)

	// Only one of two concurrent redemptions may create an account.
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); _, e := s.Register(ctx, email, password, id, code); results <- e }()
	}
	wg.Wait()
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	check(t, a)
	denied(t, b)
	var count int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM memberships m JOIN project_roles r ON m.user_id=r.user_id AND m.org_id=r.org_id
 JOIN projects p ON p.id=r.project_id WHERE m.role_key='owner' AND r.role_key='owner'`).Scan(&count))
	if count != 1 {
		t.Errorf("workspace count %d", count)
	}
	id, err = s.Challenge(ctx, email)
	check(t, err)
	_, err = s.Register(ctx, email, password, id, code)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("expected duplicate identity, got %v", err)
	}
	login, err := s.Login(ctx, customer, email, password)
	check(t, err)
	_, err = New(db, randomBytes(32), nil).Authenticate(ctx, customer, login.Token)
	denied(t, err)
	p, err := s.Authenticate(ctx, customer, login.Token)
	check(t, err)
	if p.Email != email || p.CSRFToken != login.CSRFToken || len(p.ID) != 32 || len(p.SessionID) != 32 || len(p.Roles) != 1 || p.Roles[0] != "owner" {
		t.Fatal("invalid customer session")
	}
	_, err = s.Authenticate(ctx, staff, login.Token)
	denied(t, err)
	check(t, s.Logout(ctx, staff, login.Token))
	_, err = s.Authenticate(ctx, customer, login.Token)
	check(t, err)
	check(t, s.Logout(ctx, customer, login.Token))
	_, err = s.Authenticate(ctx, customer, login.Token)
	denied(t, err)
	check(t, s.ProvisionStaff(ctx, email, password, "finance", true))
	first, err := s.Login(ctx, staff, email, password)
	check(t, err)
	if first.Token != "" || len(first.ChallengeID) != 32 {
		t.Fatal("staff did not require second factor")
	}
	_, err = db.Exec("UPDATE identities SET auth_epoch=auth_epoch+1 WHERE audience='staff'")
	check(t, err)
	_, err = s.VerifyStaff(ctx, first.ChallengeID, code)
	denied(t, err)
	first, err = s.Login(ctx, staff, email, password)
	check(t, err)
	result, err := s.VerifyStaff(ctx, first.ChallengeID, code)
	check(t, err)
	_, err = s.VerifyStaff(ctx, first.ChallengeID, code)
	denied(t, err)
	_, err = s.Authenticate(ctx, customer, result.Token)
	denied(t, err)
	_, err = New(db, randomBytes(32), nil).Authenticate(ctx, staff, result.Token)
	denied(t, err)
	p, err = s.Authenticate(ctx, staff, result.Token)
	check(t, err)
	if len(p.Roles) != 1 || p.Roles[0] != "finance" {
		t.Fatal("missing finance role")
	}
	_, err = db.Exec("UPDATE identities SET state='suspended' WHERE audience='staff'")
	check(t, err)
	_, err = s.Authenticate(ctx, staff, result.Token)
	denied(t, err)
}
