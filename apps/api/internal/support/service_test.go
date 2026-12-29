package support

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func testID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.ParseTime = true
	cfg.Net, cfg.Addr, cfg.User = "unix", socket, "root"
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := "edge_support_" + testID()[:16]
	if _, err = admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE " + name) })
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestTicketLifecycleAndAuthorization(t *testing.T) {
	db := testDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	org, project, customer, outsider, staff := testID(), testID(), testID(), testID(), testID()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'support')", org)
	exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')", project, org)
	for _, id := range []string{customer, outsider} {
		exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)", id, id+"@example.test")
	}
	exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", org, customer)

	exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff',?,1)", staff, staff+"@example.test")
	exec(`INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(UNHEX(?),UNHEX(?),'staff','support',UNHEX(REPEAT('00',16)))`, testID(), staff)
	service := New(db)
	if _, err := service.Create(ctx, outsider, project, "denied", "subject", 2, "message"); !errors.Is(err, ErrDenied) {
		t.Fatalf("outsider ticket = %v", err)
	}
	created, err := service.Create(ctx, customer, project, "open-ticket", "Need help", 2, "First message")
	if err != nil || created.State != "open" || len(created.Messages) != 1 {
		t.Fatalf("created = %+v, %v", created, err)
	}
	replayed, err := service.Create(ctx, customer, project, "open-ticket", "Need help", 2, "First message")
	if err != nil || replayed.ID != created.ID {
		t.Fatalf("replay = %+v, %v", replayed, err)
	}
	updated, err := service.AddCustomerMessage(ctx, customer, project, created.ID, "reply", "More detail")
	if err != nil || updated.State != "waiting_staff" || len(updated.Messages) != 2 {
		t.Fatalf("customer message = %+v, %v", updated, err)
	}
	if again, err := service.AddCustomerMessage(ctx, customer, project, created.ID, "reply", "More detail"); err != nil || len(again.Messages) != 2 {
		t.Fatalf("message replay returned %d messages, %v", len(again.Messages), err)
	}
	if _, err := service.AddCustomerMessage(ctx, customer, project, created.ID, "reply", "Changed"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused message key = %v", err)
	}
	if _, err = service.AddCustomerMessage(ctx, outsider, project, created.ID, "reply", "not mine"); !errors.Is(err, ErrDenied) {
		t.Fatalf("outsider message = %v", err)
	}
	replied, err := service.AddStaffMessage(ctx, staff, created.ID, "reply", "We are checking")
	if err != nil || replied.State != "waiting_customer" || replied.AssignedTo != staff || len(replied.Messages) != 3 {
		t.Fatalf("staff reply = %+v, %v", replied, err)
	}
	if _, err = service.AddStaffMessage(ctx, staff, created.ID, "reply", "We are checking"); err != nil {
		t.Fatal(err)
	}
	inbox, err := service.Inbox(ctx, customer, "", 10)
	if err != nil || len(inbox) != 1 || inbox[0].Kind != ticketReply || strings.Contains(inbox[0].Text, "We are checking") {
		t.Fatalf("incorrect inbox delivery after replay: %v", err)
	}
	if enabled, err := service.TicketNotifications(ctx, customer); err != nil || !enabled {
		t.Fatal("missing default preference")
	}
	if err = service.SetTicketNotifications(ctx, customer, false); err != nil {
		t.Fatal(err)
	}
	if _, err = service.AddStaffMessage(ctx, staff, created.ID, "reply-2", "Another reply"); err != nil {
		t.Fatal(err)
	}
	if inbox, err = service.Inbox(ctx, customer, "", 10); err != nil || len(inbox) != 1 {
		t.Fatal("opted-out customer received a ticket reply alert")
	}
	if _, err = service.AdminDetail(ctx, outsider, created.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("non-support admin detail = %v", err)
	}
	exec("UPDATE staff_roles SET scope_id=UNHEX(?) WHERE identity_id=UNHEX(?)", project, staff)
	if _, err := service.AdminDetail(ctx, staff, created.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("scoped support role read a global ticket: %v", err)
	}
	exec("UPDATE staff_roles SET scope_id=UNHEX(REPEAT('00',16)) WHERE identity_id=UNHEX(?)", staff)
	closed, err := service.AdminClose(ctx, staff, created.ID)
	if err != nil || closed.State != "closed" {
		t.Fatalf("close = %+v, %v", closed, err)
	}
	if _, err = service.AddStaffMessage(ctx, staff, created.ID, "late", "late"); !errors.Is(err, ErrConflict) {
		t.Fatalf("message after close = %v", err)
	}
}
