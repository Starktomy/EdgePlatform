package commerce

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/metering"
	"golang.org/x/crypto/bcrypt"
)

func TestForwardName(t *testing.T) {
	for _, name := range []string{"abc", "9user", "test:pass", "user.name", "CAPS", "test\n", "账号登录", strings.Repeat("x", 33)} {
		if loginName.MatchString(name) {
			t.Errorf("unexpected valid username %q", name)
		}
	}
	for _, name := range []string{"user", "user_01", strings.Repeat("x", 32)} {
		if !loginName.MatchString(name) {
			t.Errorf("rejected valid username %q", name)
		}
	}
}

type forwardFixture struct {
	*fulfillmentFixture
	right, otherRight string
}

// Exercise an actual checkout snapshot and the fulfillment worker, including
// a non-forward entitlement under the same project.
func newForwardFixture(t *testing.T) *forwardFixture {
	t.Helper()
	f := &forwardFixture{fulfillmentFixture: newFulfillmentFixture(t)}
	f.exec("INSERT INTO forward_control(id,http_port,socks_port) VALUES(1,18880,18881)")
	f.paid()
	f.exec("UPDATE journal_entries SET posted_at=UTC_TIMESTAMP(6)")
	f.process(true)
	rights, err := f.RightsPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rights {
		switch r.Kind {
		case "forward":
			f.right = r.ID
		case "subscription":
			f.otherRight = r.ID
		}
	}
	if !validID(f.right) || !validID(f.otherRight) {
		t.Fatal("missing purchased entitlements")
	}
	return f
}

func (f *forwardFixture) state(want string) ForwardLogin {
	f.t.Helper()
	list, err := f.ForwardLoginsPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil || len(list) != 1 || list[0].State != want {
		f.t.Fatalf("want %s, got %+v (%v)", want, list, err)
	}
	return list[0]
}

func (f *forwardFixture) verifyPassword(issued ForwardIssued, generation int) {
	f.t.Helper()
	var hash []byte
	err := f.db.QueryRowContext(f.ctx, `SELECT material_ref FROM credential_versions
 WHERE principal_id=UNHEX(?) AND generation=? AND revoked_at IS NULL`, issued.ID, generation).Scan(&hash)
	if err != nil {
		f.t.Fatal(err)
	}
	cost, err := bcrypt.Cost(hash)
	if err != nil || cost != 10 || len(issued.Value) != 32 || bcrypt.CompareHashAndPassword(hash, []byte(issued.Value)) != nil {
		f.t.Fatal("invalid credential verifier")
	}
	items, err := f.ForwardLoginsPage(f.ctx, f.actor, f.project, "", 10)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := json.Marshal(items)
	if err != nil || bytes.Contains(raw, hash) || bytes.Contains(raw, []byte(issued.Value)) {
		f.t.Fatal("credential material exposed by list")
	}
	f.count(0, "SELECT COUNT(*) FROM idempotency_keys WHERE action_key LIKE 'forward.%' AND result_ref<>?", issued.ID)
}

func TestForwardLifecycle(t *testing.T) {
	f := newForwardFixture(t)
	request := newID()
	ctx := WithRequestID(f.ctx, request)
	first, err := f.CreateForwardLogin(ctx, f.actor, f.project, "create", f.right, "proxy_test")
	if err != nil {
		t.Fatal(err)
	}
	f.verifyPassword(first, 1)
	v := f.state("offline")
	if v.ID != first.ID || v.EntitlementID != f.right || v.Username != "proxy_test" || v.Generation != "1" || v.ExpiresAt != first.ExpiresAt ||
		v.HTTPAddress != "127.0.0.1:18880" || v.SOCKS5Address != "127.0.0.1:18881" || v.Region != "local" ||
		!slices.Equal(v.Protocols, []string{"http", "socks5"}) {
		t.Fatalf("invalid account listing: %+v", v)
	}
	if expiry, err := time.Parse(time.RFC3339, v.ExpiresAt); err != nil || !expiry.After(time.Now()) {
		t.Fatal("invalid expiry")
	}
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE request_id=UNHEX(?) AND resource_id=UNHEX(?) AND action='forward.create'", request, v.ID)
	for _, name := range []string{"proxy_test", "proxy_changed"} {
		dup, err := f.CreateForwardLogin(ctx, f.actor, f.project, "create", f.right, name)
		if !errors.Is(err, ErrConflict) || dup.Value != "" {
			t.Fatal("creation replay issued another password")
		}
	}

	machine := newID()
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,session_epoch,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),'forward','test','online',2,1,'[]')`, machine, f.org)
	f.exec("UPDATE forward_control SET machine_id=UNHEX(?)", machine)
	f.state("offline")
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(REPEAT('a',32),UNHEX(?),REPEAT('b',32),'test',UNHEX(?),REPEAT('c',32),1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, machine, newID())
	f.exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 VALUES(UNHEX(?),UNHEX(?),2,UNHEX(?),REPEAT('a',32),UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, machine, newID(), newID())
	f.state("pending")
	f.exec("UPDATE forward_control SET active_revision=revision")
	f.state("pending")
	f.exec("UPDATE forward_control SET ready_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND")
	f.state("pending")
	f.exec("UPDATE forward_control SET ready_until=UTC_TIMESTAMP(6)+INTERVAL 1 HOUR")
	f.state("pending")
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 SELECT machine_id,UNHEX(?),machine_id,4,machine_id,revision,active_revision,'active' FROM forward_control`, f.org)
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	grant, err := metering.AllocateGrantTx(f.ctx, tx, mustHexStrict(machine), mustHexStrict(f.right), now, now.Add(time.Hour))
	if err != nil || grant == nil {
		t.Fatalf("grant %+v %v", grant, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO proxy_release_bindings(assignment_id,revision,principal_id,credential_id,generation,endpoint_id,grant_id,valid_until)
 SELECT machine_id,active_revision,UNHEX(?),UNHEX(?),1,RANDOM_BYTES(16),?,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR
 FROM forward_control`, first.ID, first.ID, grant.Id)
	f.state("active")
	f.exec("UPDATE machine_sessions SET epoch=1")
	f.state("offline")
	f.exec("UPDATE machine_sessions SET epoch=2")
	f.exec("UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6)")
	f.state("offline")
	f.exec("UPDATE machine_credentials SET revoked_at=NULL")
	f.state("active")

	// A failure publishing the revision must leave the old credential intact.
	f.exec(`CREATE TRIGGER forward_failure BEFORE UPDATE ON forward_control FOR EACH ROW
 SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected failure'`)
	if out, err := f.RotateForwardLogin(f.ctx, f.actor, f.project, "rotate", first.ID); err == nil || out.Value != "" {
		t.Fatal("failed rotation returned a credential")
	}
	f.exec("DROP TRIGGER forward_failure")
	f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE generation=1 AND revoked_at IS NULL")
	f.count(0, "SELECT COUNT(*) FROM access_revocations")
	f.count(0, "SELECT COUNT(*) FROM platform_audit WHERE action='forward.rotate'")
	next, err := f.RotateForwardLogin(f.ctx, f.actor, f.project, "rotate", first.ID)
	if err != nil || next.ID != first.ID || next.Value == first.Value {
		t.Fatalf("rotation failed: %v", err)
	}
	f.verifyPassword(next, 2)
	if v := f.state("pending"); v.Generation != "2" {
		t.Fatal("incorrect current generation")
	}
	if out, err := f.RotateForwardLogin(f.ctx, f.actor, f.project, "rotate", first.ID); !errors.Is(err, ErrConflict) || out.Value != "" {
		t.Fatal("rotation replay returned credentials")
	}
	f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE generation=1 AND revoked_at IS NOT NULL")
	f.count(1, "SELECT COUNT(*) FROM access_revocations WHERE through_generation=1 AND force_close")
	for range 2 {
		if err := f.RevokeForwardLogin(f.ctx, f.actor, f.project, "revoke", first.ID); err != nil {
			t.Fatal(err)
		}
	}
	f.state("revoked")
	f.count(0, "SELECT COUNT(*) FROM credential_versions WHERE revoked_at IS NULL")
	f.count(2, "SELECT COUNT(*) FROM access_revocations WHERE force_close")
	f.count(4, "SELECT revision FROM forward_control")
	f.count(3, "SELECT COUNT(*) FROM platform_audit WHERE action LIKE 'forward.%'")
	if _, err := f.RotateForwardLogin(f.ctx, f.actor, f.project, newID(), first.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked login rotated: %v", err)
	}
	if _, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, newID(), f.right, "proxy_test"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reserved username reused: %v", err)
	}
	newLogin, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, newID(), f.right, "replacement")
	if err != nil || newLogin.ID == first.ID {
		t.Fatalf("replacement failed: %v", err)
	}
	rows, err := f.ForwardLoginsPage(f.ctx, f.actor, f.project, "", 1)
	if err != nil || len(rows) != 2 {
		t.Fatalf("lookahead page: %v", err)
	}
	tail, err := f.ForwardLoginsPage(f.ctx, f.actor, f.project, rows[0].ID, 1)
	if err != nil || len(tail) != 1 || tail[0].ID != rows[1].ID {
		t.Fatalf("second page: %v", err)
	}
}

func TestForwardConcurrent(t *testing.T) {
	f := newForwardFixture(t)
	admin := newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer','admin@example.test',1)", admin)
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'admin')", f.org, admin)
	const n = 6
	compete := func(fn func(int) (ForwardIssued, error)) ForwardIssued {
		t.Helper()
		var wg sync.WaitGroup
		var issued [n]ForwardIssued
		var errs [n]error
		for i := range n {
			wg.Add(1)
			go func() { defer wg.Done(); issued[i], errs[i] = fn(i) }()
		}
		wg.Wait()
		var winner ForwardIssued
		for i, err := range errs {
			if err == nil {
				if winner.ID != "" || issued[i].Value == "" {
					t.Fatal("expected exactly one issuance")
				}
				winner = issued[i]
			} else if !errors.Is(err, ErrConflict) || issued[i].Value != "" {
				t.Fatalf("unexpected losing request: %v", err)
			}
		}
		if winner.ID == "" {
			t.Fatal("no issuer won")
		}
		return winner
	}
	first := compete(func(i int) (ForwardIssued, error) {
		if i%2 == 0 {
			return f.CreateForwardLogin(f.ctx, f.actor, f.project, "create", f.right, "actor_login")
		}
		return f.CreateForwardLogin(f.ctx, admin, f.project, newID(), f.right, "admin_login")
	})
	compete(func(i int) (ForwardIssued, error) {
		return f.RotateForwardLogin(f.ctx, admin, f.project, "rotate", first.ID)
	})
	f.count(1, "SELECT COUNT(*) FROM proxy_principals")
	f.count(2, "SELECT COUNT(*) FROM credential_versions")
	f.count(1, "SELECT COUNT(*) FROM credential_versions WHERE revoked_at IS NULL")
	f.count(3, "SELECT revision FROM forward_control")
	f.count(2, "SELECT COUNT(*) FROM platform_audit WHERE action LIKE 'forward.%'")
}

func TestForwardAuthorization(t *testing.T) {
	f := newForwardFixture(t)
	if _, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, newID(), f.otherRight, "subscription"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("accepted a non-forward entitlement: %v", err)
	}
	issued, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, newID(), f.right, "test_user")
	if err != nil {
		t.Fatal(err)
	}
	other, org, project := newID(), newID(), newID()
	f.exec("INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'customer','other@example.test',1)", other)
	f.exec("INSERT INTO organizations(id,name) VALUES(UNHEX(?),'other')", org)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),'other')", project, org)
	f.exec("INSERT INTO memberships(org_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),'owner')", org, other)

	denied := func(actor, scope string, want error) {
		t.Helper()
		if v, err := f.CreateForwardLogin(f.ctx, actor, scope, newID(), f.right, "forbidden"); !errors.Is(err, want) || v.Value != "" {
			t.Fatalf("unauthorized creation: %v", err)
		}
		if v, err := f.RotateForwardLogin(f.ctx, actor, scope, newID(), issued.ID); !errors.Is(err, want) || v.Value != "" {
			t.Fatalf("unauthorized rotation: %v", err)
		}
		if err := f.RevokeForwardLogin(f.ctx, actor, scope, newID(), issued.ID); !errors.Is(err, want) {
			t.Fatalf("unauthorized revocation: %v", err)
		}
	}
	denied(other, f.project, ErrNotFound)
	denied(other, project, ErrNotFound)
	if _, err := f.ForwardLoginsPage(f.ctx, other, f.project, "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign project listed: %v", err)
	}
	if rows, err := f.ForwardLoginsPage(f.ctx, other, project, "", 10); err != nil || len(rows) != 0 {
		t.Fatalf("unexpected tenant records: %v", err)
	}
	f.exec("UPDATE memberships SET role_key='finance' WHERE user_id=UNHEX(?)", f.actor)
	denied(f.actor, f.project, ErrDenied)
	if _, err := f.ForwardLoginsPage(f.ctx, f.actor, f.project, "", 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("billing principal listed credentials: %v", err)
	}
	f.exec("UPDATE memberships SET role_key='owner' WHERE user_id=UNHEX(?)", f.actor)
	f.exec("UPDATE entitlements SET state='revoked' WHERE id=UNHEX(?)", f.right)
	denied(f.actor, f.project, ErrNotFound)
	f.state("revoked")
	f.exec("UPDATE entitlements SET state='active' WHERE id=UNHEX(?)", f.right)
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)")
	denied(f.actor, f.project, ErrNotFound)
	f.state("expired")
	f.count(2, "SELECT revision FROM forward_control")
	f.count(1, "SELECT COUNT(*) FROM credential_versions")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action LIKE 'forward.%'")
}
