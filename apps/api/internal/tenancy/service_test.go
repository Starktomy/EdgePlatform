package tenancy

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

type fixture struct {
	t                     *testing.T
	ctx                   context.Context
	db                    *sql.DB
	org, otherOrg         string
	project, otherProject string
	owner, admin, member  string
	outsider, otherOwner  string
}

func testID() string {
	var value [16]byte
	_, _ = rand.Read(value[:])
	return hex.EncodeToString(value[:])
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
	name := "edge_tenancy_" + testID()[:16]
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

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	f := &fixture{t: t, ctx: ctx, db: testDB(t), org: testID(), otherOrg: testID(),
		project: testID(), otherProject: testID(), owner: testID(), admin: testID(), member: testID(),
		outsider: testID(), otherOwner: testID()}
	f.exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'Team')", f.org)
	f.exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'Other')", f.otherOrg)
	for _, account := range []struct{ id, email, org, role string }{
		{f.owner, "owner@example.test", f.org, "owner"},
		{f.admin, "admin@example.test", f.org, "admin"},
		{f.member, "member@example.test", f.org, "member"},
		{f.outsider, "outside@example.test", "", ""},
		{f.otherOwner, "other@example.test", f.otherOrg, "owner"},
	} {
		f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer',?,1)`, account.id, []byte(account.email))
		if account.org != "" {
			f.exec(`INSERT INTO memberships(org_id,user_id,audience,role_key) VALUES(UNHEX(?),UNHEX(?),'customer',?)`, account.org, account.id, account.role)
		}
	}
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'default')", f.project, f.org)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'other')", f.otherProject, f.otherOrg)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, f.org, f.project, f.owner)
	f.exec(`INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, f.otherOrg, f.otherProject, f.otherOwner)
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.db.ExecContext(f.ctx, query, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) count(query string, args ...any) int {
	f.t.Helper()
	var count int
	if err := f.db.QueryRowContext(f.ctx, query, args...).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func TestMemberLifecyclePermissionsAndIdempotency(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	if _, err := service.AddMember(f.ctx, f.member, f.org, "member-denied", "outside@example.test", "member"); !errors.Is(err, ErrDenied) {
		t.Fatalf("member added another principal: %v", err)
	}
	added, err := service.AddMember(f.ctx, f.admin, f.org, "add-outsider", "OUTSIDE@example.test", "member")
	if err != nil || added != f.outsider {
		t.Fatalf("added = %q, %v", added, err)
	}
	replay, err := service.AddMember(f.ctx, f.admin, f.org, "add-outsider", "outside@example.test", "member")
	if err != nil || replay != added {
		t.Fatalf("replay = %q, %v", replay, err)
	}
	if _, err = service.AddMember(f.ctx, f.admin, f.org, "add-outsider", "outside@example.test", "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("idempotency key reuse accepted: %v", err)
	}
	if _, err = service.AddMember(f.ctx, f.admin, f.org, "missing-account", "missing@example.test", "member"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing identity = %v", err)
	}
	members, err := service.MembersPage(f.ctx, f.member, f.org, "", 25)
	if err != nil || len(members) != 4 || members[0].Email == "" {
		t.Fatalf("members = %+v, %v", members, err)
	}
	if _, err = service.MembersPage(f.ctx, f.otherOwner, f.org, "", 25); !errors.Is(err, ErrDenied) {
		t.Fatalf("cross-org read = %v", err)
	}
	if _, err = service.SetMemberRole(f.ctx, f.owner, f.org, "demote-last", f.owner, "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("last owner demoted: %v", err)
	}
	if _, err = service.SetMemberRole(f.ctx, f.admin, f.org, "self-promote", f.admin, "owner"); !errors.Is(err, ErrDenied) {
		t.Fatalf("admin granted itself ownership: %v", err)
	}
	if _, err = service.AddMember(f.ctx, f.admin, f.org, "invite-owner", "other@example.test", "owner"); !errors.Is(err, ErrDenied) {
		t.Fatalf("admin granted a new owner: %v", err)
	}
	if _, err = service.RemoveMember(f.ctx, f.admin, f.org, "remove-original", f.owner); !errors.Is(err, ErrDenied) {
		t.Fatalf("admin removed owner: %v", err)
	}
	if _, err = service.SetMemberRole(f.ctx, f.owner, f.org, "promote-admin", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err = service.SetMemberRole(f.ctx, f.owner, f.org, "demote-owner", f.owner, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT COUNT(*) FROM platform_audit WHERE org_id=UNHEX(?) AND action LIKE 'tenancy.member.%'`, f.org); n != 3 {
		t.Fatalf("membership audits = %d", n)
	}
}

func TestRemovalCannotOrphanProjectsAndCleansRoles(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	if _, err := service.RemoveMember(f.ctx, f.owner, f.org, "remove-owner", f.owner); !errors.Is(err, ErrConflict) {
		t.Fatalf("sole org owner removed: %v", err)
	}
	if _, err := service.SetProjectRole(f.ctx, f.admin, f.org, f.project, "second-project-owner", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetMemberRole(f.ctx, f.owner, f.org, "second-org-owner", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	removed, err := service.RemoveMember(f.ctx, f.admin, f.org, "remove-second-owner", f.owner)
	if err != nil || removed != f.owner {
		t.Fatalf("remove = %q, %v", removed, err)
	}
	if n := f.count(`SELECT COUNT(*) FROM project_roles WHERE org_id=UNHEX(?) AND user_id=UNHEX(?)`, f.org, f.owner); n != 0 {
		t.Fatalf("removed member retained %d project roles", n)
	}
	replay, err := service.RemoveMember(f.ctx, f.admin, f.org, "remove-second-owner", f.owner)
	if err != nil || replay != f.owner {
		t.Fatalf("idempotent remove = %q, %v", replay, err)
	}
	if _, err := service.RemoveProjectRole(f.ctx, f.admin, f.org, f.project, "remove-last-project-owner", f.admin); !errors.Is(err, ErrConflict) {
		t.Fatalf("last project owner removed: %v", err)
	}
}

func TestProjectAndRoleManagementAreScoped(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	project, err := service.CreateProject(f.ctx, f.owner, f.org, "create-alpha", "Alpha")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := service.CreateProject(f.ctx, f.owner, f.org, "create-alpha", "Alpha")
	if err != nil || replay != project {
		t.Fatalf("project replay = %q, %v", replay, err)
	}
	if _, err = service.CreateProject(f.ctx, f.owner, f.org, "duplicate-alpha", "Alpha"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate project = %v", err)
	}
	if n := f.count(`SELECT COUNT(*) FROM project_roles WHERE project_id=UNHEX(?) AND user_id=UNHEX(?) AND role_key='owner'`, project, f.owner); n != 1 {
		t.Fatalf("creator project role = %d", n)
	}
	if _, err = service.SetProjectRole(f.ctx, f.owner, f.org, project, "reader", f.member, "reader"); err != nil {
		t.Fatal(err)
	}
	if _, err = service.SetProjectRole(f.ctx, f.owner, f.org, project, "developer", f.member, "developer"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT COUNT(*) FROM project_roles WHERE project_id=UNHEX(?) AND user_id=UNHEX(?)`, project, f.member); n != 1 {
		t.Fatalf("member retained %d roles", n)
	}
	roles, err := service.ProjectRolesPage(f.ctx, f.member, f.org, project, "", 25)
	if err != nil || len(roles) != 2 {
		t.Fatalf("roles = %+v, %v", roles, err)
	}
	if _, err = service.SetProjectRole(f.ctx, f.owner, f.org, f.otherProject, "cross-project", f.member, "reader"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org project accepted: %v", err)
	}
	if _, err = service.SetProjectRole(f.ctx, f.owner, f.org, project, "outsider", f.outsider, "reader"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-member received project role: %v", err)
	}
	batchCount := f.count(`SELECT COUNT(*) FROM idempotency_keys WHERE actor_id=UNHEX(?) AND action_key='tenancy.project.create'`, f.owner)
	if batchCount != 1 {
		t.Fatalf("project idempotency rows = %d", batchCount)
	}
}

func TestLastProjectOwnerAndAuditAreTransactional(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	if _, err := service.SetProjectRole(f.ctx, f.admin, f.org, f.project, "demote-only", f.owner, "reader"); !errors.Is(err, ErrConflict) {
		t.Fatalf("last project owner demoted: %v", err)
	}
	if _, err := service.SetProjectRole(f.ctx, f.admin, f.org, f.project, "add-owner", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetProjectRole(f.ctx, f.admin, f.org, f.project, "demote-one", f.owner, "admin"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(`SELECT COUNT(*) FROM platform_audit WHERE org_id=UNHEX(?) AND action='tenancy.project.role'`, f.org); n != 2 {
		t.Fatalf("project role audits = %d", n)
	}
}

func TestConcurrentDemotionsNeverRemoveTheLastOwner(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	if _, err := service.SetMemberRole(f.ctx, f.owner, f.org, "make-second-owner", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for actor, target := range map[string]string{f.owner: f.owner, f.admin: f.admin} {
		go func(actor, target string) {
			<-start
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, err := service.SetMemberRole(ctx, actor, f.org, "concurrent-"+target, target, "admin")
			results <- err
		}(actor, target)
	}
	close(start)
	succeeded, conflicted := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrConflict):
			conflicted++
		default:
			t.Fatalf("unexpected demotion error: %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("concurrent demotions succeeded=%d conflicted=%d", succeeded, conflicted)
	}
	if owners := f.count(`SELECT COUNT(*) FROM memberships WHERE org_id=UNHEX(?) AND role_key='owner'`, f.org); owners != 1 {
		t.Fatalf("remaining organization owners = %d", owners)
	}
}

func TestProjectOwnerRemovalRequiresActiveSuccessor(t *testing.T) {
	f := newFixture(t)
	svc := New(f.db)
	f.exec("UPDATE project_roles SET user_id=UNHEX(?) WHERE project_id=UNHEX(?)", f.member, f.project)
	f.exec("UPDATE identities SET state='suspended' WHERE id=UNHEX(?)", f.member)
	if _, err := svc.RemoveMember(f.ctx, f.owner, f.org, "remove-suspended", f.member); !errors.Is(err, ErrConflict) {
		t.Fatalf("removed suspended sole owner: %v", err)
	}
	if _, err := svc.SetProjectRole(f.ctx, f.owner, f.org, f.project, "add-project-owner", f.admin, "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RemoveProjectRole(f.ctx, f.owner, f.org, f.project, "remove-active", f.admin); !errors.Is(err, ErrConflict) {
		t.Fatalf("used inactive successor: %v", err)
	}
	f.exec("UPDATE identities SET state='active' WHERE id=UNHEX(?)", f.member)
	results := make(chan error, 2)
	go func() {
		_, err := svc.RemoveMember(f.ctx, f.owner, f.org, "remove-member-owner", f.member)
		results <- err
	}()
	go func() {
		_, err := svc.RemoveProjectRole(f.ctx, f.owner, f.org, f.project, "remove-role-owner", f.admin)
		results <- err
	}()
	success, conflict := 0, 0
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrConflict):
			conflict++
		default:
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 ||
		f.count("SELECT COUNT(*) FROM project_roles WHERE project_id=UNHEX(?) AND role_key='owner'", f.project) != 1 ||
		f.count("SELECT COUNT(*) FROM platform_audit WHERE org_id=UNHEX(?) AND action IN ('tenancy.project.role.remove','tenancy.member.remove')", f.org) != 1 {
		t.Fatal("owner removal was not serialized and audited exactly once")
	}
}
