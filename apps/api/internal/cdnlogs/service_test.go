package cdnlogs

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	control "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/protobuf/proto"
)

type fixture struct {
	t                         *testing.T
	ctx                       context.Context
	db                        *sql.DB
	machine, assignment, site []byte
}

func random(size int) []byte {
	value := make([]byte, size)
	_, _ = rand.Read(value)
	return value
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	cfg.ParseTime = true
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	name := "edge_access_" + hex.EncodeToString(random(8))
	_, err = admin.Exec("CREATE DATABASE " + name)
	must(t, err)
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE " + name) })
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	must(t, migrations.Apply(ctx, db, "../../../../db/schema.sql"))
	f := &fixture{t: t, ctx: ctx, db: db, machine: random(16), assignment: random(16), site: random(16)}
	org, project := random(16), random(16)
	machine, assignment, site := f.machine, f.assignment, f.site
	product, version, order, item, contract, entitlement, operation := random(16), random(16), random(16), random(16), random(16), random(16), random(16)
	run := func(query string, args ...any) {
		t.Helper()
		_, err := db.ExecContext(ctx, query, args...)
		must(t, err)
	}
	run("INSERT INTO organizations(id,name) VALUES (?,'access')", org)
	run("INSERT INTO projects(id,org_id,name) VALUES (?,?,'default')", project, org)
	run("INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities) VALUES(?,?,'access','local','enrolled',1,'[]')", machine, org)
	run("INSERT INTO products(id,name,state,sort_order,created_at) VALUES (?,'cdn','published',0,UTC_TIMESTAMP(6))", product)
	run("INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(?,?,1,'{}')", version, product)
	run("INSERT INTO plan_items(plan_version,line_no,kind,policy) VALUES(?,1,'cdn','{}')", version)
	run("INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote) VALUES (?,?,?,?,?,'paid',100,'CNY','{}')", order, org, project, random(16), random(32))
	run("INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key) VALUES(?,?,?,?,100,'new')", item, order, project, version)
	run("INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state) VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 MONTH,'active')", contract, project, item, version)
	run("INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state) VALUES(?,?,?,?,1,'cdn',1,'active')", entitlement, project, contract, version)
	run("INSERT INTO cdn_sites(id,project_id,entitlement_id,revision,config_ref) VALUES(?,?,?,1,X'7b7d')", site, project, entitlement)
	run("INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state) VALUES(?,?,?,3,?,1,1,'active')", assignment, org, machine, assignment)
	run("INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,expires_at,first_epoch,last_dispatch_epoch) VALUES(?,?,?,1,?,X'00',UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,1,1)", operation, machine, assignment, random(16))
	run("INSERT INTO cdn_release_sites(operation_id,site_id,project_id,entitlement_id,serve_until) VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)", operation, site, project, entitlement)
	return f
}

func (f *fixture) makeBatch(sequence uint64) *control.CDNAccessBatch {
	f.t.Helper()
	now := time.Now().UTC()
	lines := make([]*control.CDNAccessLine, 2)
	for index := range lines {
		lines[index] = &control.CDNAccessLine{RequestId: random(16), SampledAtUnixMs: now.UnixMilli(),
			Status: 200, Method: "GET", Path: "/asset", DeliveredBytes: uint64(100 + index),
			Cache: control.CDNAccessLine_CACHE_STATUS_MISS, DurationMs: 12}
	}
	payload, err := proto.Marshal(&control.CDNAccessLines{Lines: lines})
	must(f.t, err)
	digest := sha256.Sum256(payload)
	return &control.CDNAccessBatch{BatchId: random(16), AssignmentId: f.assignment, SiteId: f.site,
		Sequence: sequence, FromUnixMs: now.Add(-time.Second).UnixMilli(), ToUnixMs: now.UnixMilli(),
		Payload: payload, PayloadSha256: digest[:], PolicyRevision: 1}
}

func TestIngestStoresDeduplicatesAndRejectsConflicts(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	batch := f.makeBatch(1)
	stored, err := service.Ingest(f.ctx, f.machine, batch)
	must(t, err)
	if stored.Disposition != control.Disposition_STORED {
		t.Fatalf("stored disposition = %v", stored.Disposition)
	}
	duplicate, err := service.Ingest(f.ctx, f.machine, batch)
	must(t, err)
	if duplicate.Disposition != control.Disposition_DUPLICATE {
		t.Fatalf("duplicate disposition = %v", duplicate.Disposition)
	}
	changed := proto.Clone(batch).(*control.CDNAccessBatch)
	changed.FromUnixMs--
	replayed, err := service.Ingest(f.ctx, f.machine, changed)
	must(t, err)
	if replayed.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("altered envelope = %v", replayed.Disposition)
	}
	conflict := proto.Clone(batch).(*control.CDNAccessBatch)
	conflict.BatchId = random(16)
	quarantined, err := service.Ingest(f.ctx, f.machine, conflict)
	must(t, err)
	if quarantined.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("sequence conflict disposition = %v", quarantined.Disposition)
	}
	var count int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM cdn_access_logs").Scan(&count))
	if count != 2 {
		t.Fatalf("stored access lines = %d", count)
	}
	var n, size int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT SUM(requests),SUM(delivered_bytes) FROM cdn_access_hours WHERE cache_state=?", CacheMiss).Scan(&n, &size))
	if n != 2 || size != 201 {
		t.Fatalf("duplicate cache totals %d / %d", n, size)
	}
}

func TestIngestRejectsInvalidPayloadAndWrongRelease(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	batch := f.makeBatch(1)
	batch.PayloadSha256[0] ^= 1
	ack, err := service.Ingest(f.ctx, f.machine, batch)
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE || len(ack.BatchId) != 16 {
		t.Fatalf("invalid ack = %v", ack)
	}
	batch = f.makeBatch(1)
	ack, err = service.Ingest(f.ctx, random(16), batch)
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("wrong machine disposition = %v", ack.Disposition)
	}
	var count int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM cdn_access_batches").Scan(&count))
	if count != 0 || !bytes.Equal(ack.BatchId, batch.BatchId) {
		t.Fatal("rejected batch was stored")
	}
}

func TestIngestFullBatchIsAtomic(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	batch := f.makeBatch(1)
	var payload control.CDNAccessLines
	must(t, proto.Unmarshal(batch.Payload, &payload))
	for len(payload.Lines) < maxBatchLines {
		line := proto.Clone(payload.Lines[0]).(*control.CDNAccessLine)
		line.RequestId = random(16)
		payload.Lines = append(payload.Lines, line)
	}
	submit := func(want control.Disposition) {
		t.Helper()
		raw, err := proto.Marshal(&payload)
		must(t, err)
		digest := sha256.Sum256(raw)
		batch.Payload, batch.PayloadSha256 = raw, digest[:]
		ack, err := service.Ingest(f.ctx, f.machine, batch)
		must(t, err)
		if ack.Disposition != want {
			t.Fatalf("got %v want %v", ack.Disposition, want)
		}
	}
	payload.Lines[0].Path = "/asset?secret=redacted"
	submit(control.Disposition_QUARANTINE)
	payload.Lines[0].Path = "/asset"
	submit(control.Disposition_STORED)
	batch.BatchId, batch.Sequence = random(16), 2
	for _, line := range payload.Lines[:maxBatchLines-1] {
		line.RequestId = random(16)
	}
	submit(control.Disposition_QUARANTINE)
	var batches, lines int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*),(SELECT COUNT(*) FROM cdn_access_logs) FROM cdn_access_batches").Scan(&batches, &lines))
	if batches != 1 || lines != maxBatchLines {
		t.Fatalf("partial batch persisted: %d, %d", batches, lines)
	}
}

func TestIngestQuarantinesReleaseWithoutTenantSite(t *testing.T) {
	f := newFixture(t)
	_, err := f.db.ExecContext(f.ctx, "DELETE FROM cdn_sites WHERE id=?", f.site)
	must(t, err)
	ack, err := New(f.db).Ingest(f.ctx, f.machine, f.makeBatch(1))
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("unknown historical site: %v", ack.Disposition)
	}
}

func TestIngestRequiresADispatchedRelease(t *testing.T) {
	f := newFixture(t)
	_, err := f.db.ExecContext(f.ctx, "UPDATE cdn_releases SET first_epoch=NULL,last_dispatch_epoch=NULL")
	must(t, err)
	ack, err := New(f.db).Ingest(f.ctx, f.machine, f.makeBatch(1))
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("undispatched revision: %v", ack.Disposition)
	}
}

func TestWAFEvidenceRequiresTheDispatchedRevisionAndDeduplicates(t *testing.T) {
	f := newFixture(t)
	var v, p = random(16), random(16)
	run := func(q string, a ...any) { _, err := f.db.ExecContext(f.ctx, q, a...); must(t, err) }
	run("INSERT INTO site_versions(id,site_id,revision,base_rev,digest,config_ref,state) VALUES(?,?,3,1,?,X'00','published')", v, f.site, random(32))
	run(`INSERT INTO waf_policies(id,name,revision,mode_key,rules) VALUES(?,'first',1,'enforce','[{"priority":1,"action":"log"},{"priority":2,"action":"block"}]')`, p)
	run("INSERT INTO waf_bindings(id,version_id,policy_id,priority,mode_key) VALUES(?,?,?,0,'enforce')", random(16), v, p)
	batch := f.makeBatch(1)
	var payload control.CDNAccessLines
	must(t, proto.Unmarshal(batch.Payload, &payload))
	l := payload.Lines[0]
	l.Status = 403
	l.WafHits = []*control.WAFHit{{Priority: 1, Decision: "observe"}, {Priority: 2, Decision: "block"}}
	submit := func(want control.Disposition) {
		t.Helper()
		raw, err := proto.Marshal(&payload)
		must(t, err)
		sum := sha256.Sum256(raw)
		batch.Payload, batch.PayloadSha256 = raw, sum[:]
		ack, err := New(f.db).Ingest(f.ctx, f.machine, batch)
		must(t, err)
		if ack.Disposition != want {
			t.Fatal(ack.Disposition)
		}
	}
	submit(control.Disposition_QUARANTINE)
	run("UPDATE cdn_release_sites SET site_revision=3")
	l.WafHits[1].Priority = 8
	submit(control.Disposition_QUARANTINE)
	l.WafHits[1].Priority = 1
	submit(control.Disposition_QUARANTINE)
	l.WafHits[1].Priority = 2
	l.WafHits[1].Decision = "challenge"
	submit(control.Disposition_QUARANTINE)
	l.WafHits[1].Decision = "block"
	submit(control.Disposition_STORED)
	submit(control.Disposition_DUPLICATE)
	var n int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM cdn_waf_events WHERE policy_id=? AND request_id=?", p, l.RequestId).Scan(&n))
	if n != 2 {
		t.Fatal(n)
	}
	// Offline retention operations may touch ordinary lines only. A review
	// must survive pruning, replay, restore and attempted parent deletions.
	run("INSERT INTO security_reviews(request_id,priority,actor_id,reason,recorded_at) VALUES(?,1,?,'review',UTC_TIMESTAMP(6))", l.RequestId, random(16))
	run("UPDATE cdn_access_batches SET range_from=range_from-INTERVAL 32 DAY,range_to=range_to-INTERVAL 32 DAY,received_at=received_at-INTERVAL 32 DAY")
	run("UPDATE cdn_access_logs SET sampled_at=sampled_at-INTERVAL 32 DAY")
	service := New(f.db)
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	archive := func(prune bool, want int) {
		t.Helper()
		n, err := service.Archive(f.ctx, dir, 30, 4, prune)
		if err != nil || n != want {
			t.Fatalf("prune=%t count=%d, %v", prune, n, err)
		}
	}
	count := func(want int) {
		t.Helper()
		var logs, reviews, hits int
		must(t, f.db.QueryRowContext(f.ctx, `SELECT COUNT(*),(SELECT COUNT(*) FROM security_reviews),(SELECT COUNT(*) FROM cdn_waf_events) FROM cdn_access_logs`).Scan(&logs, &reviews, &hits))
		if logs != want || reviews != 1 || hits != 2 {
			t.Fatalf("logs=%d reviews=%d events=%d", logs, reviews, hits)
		}
	}
	archive(true, 0)
	archive(false, 1)
	count(2)
	path := archivePath(dir, batch.BatchId)
	saved, err := os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, []byte("damaged"), 0600))
	if _, err = service.Archive(f.ctx, dir, 30, 4, true); err == nil {
		t.Fatal("pruned an unverified archive")
	}
	count(2)
	must(t, os.WriteFile(path, saved, 0600))
	archive(true, 1)
	archive(true, 0)
	count(1)
	if _, err = f.db.ExecContext(f.ctx, "DELETE FROM cdn_access_logs WHERE request_id=?", l.RequestId); err == nil {
		t.Fatal("removed WAF evidence")
	}
	if _, err = f.db.ExecContext(f.ctx, "DELETE FROM cdn_waf_events WHERE request_id=? AND priority=1", l.RequestId); err == nil {
		t.Fatal("removed security review")
	}
	must(t, service.RestoreArchive(f.ctx, dir, hex.EncodeToString(batch.BatchId)))
	count(2)

}

func TestRedactSubscriptionPaths(t *testing.T) {
	for _, path := range []string{"/s/example", "//s/example", "/%73%2fexample", "/a/../s/example"} {
		if RedactPath(path) != "/s/[redacted]" {
			t.Errorf("unredacted path %q", path)
		}
	}
	for _, path := range []string{"/styles/example", "/assets/s/image.png", "/sitemap.xml"} {
		if RedactPath(path) != path {
			t.Errorf("unexpected redaction for %q", path)
		}
	}
}
