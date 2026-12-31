package metering

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	control "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/protobuf/proto"
)

type fixture struct {
	t                      *testing.T
	ctx                    context.Context
	db                     *sql.DB
	org, project           []byte
	machine, assignment    []byte
	entitlement, principal []byte
	credential, actor      []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.ParseTime = true
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { admin.Close() })
	name := "edge_meter_" + hex.EncodeToString(random(16))
	_, err = admin.Exec("CREATE DATABASE " + name)
	must(t, err)
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	f := &fixture{
		t: t, ctx: ctx, db: db, org: random(16), project: random(16),
		machine: random(16), assignment: random(16), entitlement: random(16),
		principal: random(16), credential: random(16), actor: random(16),
	}
	f.exec("INSERT INTO organizations(id,name) VALUES (?,'meter')", f.org)
	f.exec("INSERT INTO projects(id,org_id,name) VALUES (?,?,'default')", f.project, f.org)
	f.exec(`INSERT INTO identities(id,audience,email_key,auth_epoch)
 VALUES(?, 'customer', ?, 1)`, f.actor, "meter-"+hex.EncodeToString(f.actor)+"@example.test")
	f.exec(`INSERT INTO memberships(org_id,user_id,audience,role_key)
 VALUES(?,?,'customer','owner')`, f.org, f.actor)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'machine','local','enrolled',1,'[]')`, f.machine, f.org)
	product, version, order, item, contract := random(16), random(16), random(16), random(16), random(16)
	f.exec(`INSERT INTO products(id,name,state,sort_order,created_at)
 VALUES(?, 'proxy', 'published', 0, UTC_TIMESTAMP(6))`, product)
	f.exec(`INSERT INTO plan_versions(id,product_id,revision,terms) VALUES(?,?,1,'{}')`, version, product)
	f.exec(`INSERT INTO plan_items(plan_version,line_no,kind,policy)
 VALUES(?,1,'subscription','{"quota_bytes":200}')`, version)
	f.exec(`INSERT INTO orders(id,org_id,project_id,request_key,request_digest,state,amount_minor,currency,quote)
 VALUES(?,?,?,?,?,'paid',100,'CNY','{}')`, order, f.org, f.project, random(16), random(32))
	f.exec(`INSERT INTO order_items(id,order_id,project_id,plan_version,amount_minor,action_key)
 VALUES(?,?,?,?,100,'new')`, item, order, f.project, version)
	f.exec(`INSERT INTO contracts(id,project_id,original_item,plan_version,valid_until,state)
 VALUES(?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 MONTH,'active')`, contract, f.project, item, version)
	f.exec(`INSERT INTO entitlements(id,project_id,contract_id,plan_version,line_no,kind,revision,state)
 VALUES(?,?,?,?,1,'subscription',1,'active')`, f.entitlement, f.project, contract, version)
	f.exec("INSERT INTO proxy_realms(id,name,allowed_protocols,revision) VALUES (?,'meter','[\"vless\"]',1)", random(16))
	var realm []byte
	must(t, db.QueryRowContext(ctx, "SELECT id FROM proxy_realms LIMIT 1").Scan(&realm))
	f.exec(`INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,policy)
 VALUES(?,?,?,'subscription',?,'{}')`, f.principal, f.project, f.entitlement, realm)
	f.exec(`INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until)
 VALUES(?,1,?,X'01',UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, f.credential, f.principal)
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(?,?,?,4,?,1,1,'active')`, f.assignment, f.org, f.machine, f.machine)
	return f
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	_, err := f.db.ExecContext(f.ctx, query, args...)
	must(f.t, err)
}

func (f *fixture) batch(seq uint64, quantity uint64) *control.UsageBatch {
	f.t.Helper()
	now := time.Now().UTC()
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(f.t, err)
	defer tx.Rollback()
	grant, err := AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, now, now.Add(time.Hour))
	must(f.t, err)
	must(f.t, tx.Commit())
	payload, err := proto.Marshal(&control.UsageLines{Lines: []*control.UsageLine{{
		PrincipalId: f.principal, EntitlementId: f.entitlement, CredentialId: f.credential,
		QuotaGrantId: grant.Id, CredentialGeneration: 1, ResourceId: f.assignment, Metric: "proxy_transfer",
		UploadBytes: quantity / 2, DownloadBytes: quantity - quantity/2, Quantity: quantity,
	}}})
	must(f.t, err)
	sum := sha256.Sum256(payload)
	return &control.UsageBatch{
		BatchId: random(16), AssignmentId: f.assignment, MeterEpoch: random(16),
		Sequence: seq, FromUnixMs: now.Add(-time.Second).UnixMilli(), ToUnixMs: now.UnixMilli(),
		Payload: payload, PayloadSha256: sum[:], PolicyRevision: 1,
	}
}

func TestIngestStoresDeduplicatesAndAccountsQuota(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	batch := f.batch(1, 150)

	ack, err := service.Ingest(f.ctx, f.machine, batch)
	must(t, err)
	if ack.Disposition != control.Disposition_STORED || string(ack.BatchId) != string(batch.BatchId) {
		t.Fatalf("stored ack = %v", ack)
	}
	var consumed uint64
	must(t, f.db.QueryRowContext(f.ctx, `SELECT qp.consumed FROM quota_periods qp
 JOIN quota_pools q ON q.id=qp.pool_id JOIN quota_members qm ON qm.period_id=qp.id
 WHERE q.project_id=? AND q.metric='proxy_transfer' AND qm.entitlement_id=?`, f.project, f.entitlement).Scan(&consumed))
	if consumed != 150 {
		t.Fatalf("consumed = %d, want 150", consumed)
	}
	var contiguous, maxSeen uint64
	must(t, f.db.QueryRowContext(f.ctx, `SELECT contiguous_seq,max_seen FROM meter_checkpoints
 WHERE assignment_id=? AND meter_epoch=?`, f.assignment, batch.MeterEpoch).Scan(&contiguous, &maxSeen))
	if contiguous != 1 || maxSeen != 1 {
		t.Fatalf("checkpoint = %d/%d", contiguous, maxSeen)
	}

	ack, err = service.Ingest(f.ctx, f.machine, batch)
	must(t, err)
	if ack.Disposition != control.Disposition_DUPLICATE {
		t.Fatalf("duplicate ack = %v", ack)
	}
	var batches int
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM usage_batches").Scan(&batches))
	if batches != 1 {
		t.Fatalf("batch count = %d", batches)
	}
	must(t, f.db.QueryRowContext(f.ctx, `SELECT qp.consumed FROM quota_periods qp
 JOIN quota_pools q ON q.id=qp.pool_id WHERE q.project_id=?`, f.project).Scan(&consumed))
	if consumed != 150 {
		t.Fatalf("duplicate changed quota to %d", consumed)
	}
}

func TestIngestQuarantinesConflictsAndClosesSequenceOnlyWhenContiguous(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	first := f.batch(1, 20)
	ack, err := service.Ingest(f.ctx, f.machine, first)
	must(t, err)
	if ack.Disposition != control.Disposition_STORED {
		t.Fatalf("first ack = %v", ack)
	}

	conflict := f.batch(1, 21)
	conflict.MeterEpoch = first.MeterEpoch
	ack, err = service.Ingest(f.ctx, f.machine, conflict)
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("conflict ack = %v", ack)
	}

	third := f.batch(3, 30)
	third.MeterEpoch = first.MeterEpoch
	ack, err = service.Ingest(f.ctx, f.machine, third)
	must(t, err)
	if ack.Disposition != control.Disposition_STORED {
		t.Fatalf("third ack = %v", ack)
	}
	var contiguous, maxSeen uint64
	must(t, f.db.QueryRowContext(f.ctx, `SELECT contiguous_seq,max_seen FROM meter_checkpoints
 WHERE assignment_id=? AND meter_epoch=?`, f.assignment, first.MeterEpoch).Scan(&contiguous, &maxSeen))
	if contiguous != 1 || maxSeen != 3 {
		t.Fatalf("gap checkpoint = %d/%d", contiguous, maxSeen)
	}

	second := f.batch(2, 10)
	second.MeterEpoch = first.MeterEpoch
	ack, err = service.Ingest(f.ctx, f.machine, second)
	must(t, err)
	if ack.Disposition != control.Disposition_STORED {
		t.Fatalf("second ack = %v", ack)
	}
	must(t, f.db.QueryRowContext(f.ctx, `SELECT contiguous_seq,max_seen FROM meter_checkpoints
 WHERE assignment_id=? AND meter_epoch=?`, f.assignment, first.MeterEpoch).Scan(&contiguous, &maxSeen))
	if contiguous != 3 || maxSeen != 3 {
		t.Fatalf("closed checkpoint = %d/%d", contiguous, maxSeen)
	}

	wrongMachine := f.batch(4, 10)
	wrongMachine.MeterEpoch = first.MeterEpoch
	ack, err = service.Ingest(f.ctx, random(16), wrongMachine)
	must(t, err)
	if ack.Disposition != control.Disposition_QUARANTINE {
		t.Fatalf("wrong machine ack = %v", ack)
	}
}

func random(n int) []byte {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return raw
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestProjectUsageRequiresReadableProjectAndPagesImmutableTotals(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	for _, seq := range []uint64{1, 2} {
		ack, err := service.Ingest(f.ctx, f.machine, f.batch(seq, 10*seq))
		must(t, err)
		if ack.Disposition != control.Disposition_STORED {
			t.Fatalf("ack = %v", ack)
		}
	}
	rows, err := service.ProjectUsage(f.ctx, hex.EncodeToString(f.actor), hex.EncodeToString(f.project), "proxy_", "", 1)
	must(t, err)
	if len(rows) != 1 || rows[0].Metric != "proxy_transfer" || rows[0].Unit != "bytes" ||
		rows[0].Raw != "20" || rows[0].Billed != "20" || rows[0].SampledAt.IsZero() {
		t.Fatalf("usage rows = %+v", rows)
	}
	if len(rows[0].Cursor) != 32 {
		t.Fatalf("invalid cursor %q", rows[0].Cursor)
	}
	f.ingest(f.machine, f.batch(3, 30), control.Disposition_STORED)
	rows, err = service.ProjectUsage(f.ctx, hex.EncodeToString(f.actor), hex.EncodeToString(f.project), "proxy_", rows[0].Cursor, 1)
	must(t, err)
	if len(rows) != 1 || rows[0].Raw != "10" {
		t.Fatalf("second page = %+v", rows)
	}
	if _, err = service.ProjectUsage(f.ctx, hex.EncodeToString(random(16)), hex.EncodeToString(f.project), "", "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown actor error = %v", err)
	}
}

func TestAllocateGrantReservesOnceAndSharesPeriod(t *testing.T) {
	f := newFixture(t)
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(t, err)
	grant, err := AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, time.Now(), time.Now().Add(time.Hour))
	must(t, err)
	if grant == nil || grant.ReservedUnits != 200 || len(grant.Id) != 16 {
		t.Fatalf("grant = %+v", grant)
	}
	again, err := AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, time.Now(), time.Now().Add(time.Hour))
	must(t, err)
	if again == nil || !bytes.Equal(again.Id, grant.Id) || again.ReservedUnits != 200 {
		t.Fatalf("second grant = %+v", again)
	}
	must(t, tx.Commit())
	var count, outstanding uint64
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM quota_grants").Scan(&count))
	must(t, f.db.QueryRowContext(f.ctx, "SELECT outstanding FROM quota_periods").Scan(&outstanding))
	if count != 1 || outstanding != 200 {
		t.Fatalf("grants=%d outstanding=%d", count, outstanding)
	}
}

func TestAllocateGrantReconcilesOutstandingAndRejectsConflicts(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(t, err)
	grant, err := AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, now, now.Add(time.Hour))
	must(t, err)
	must(t, tx.Commit())
	if grant == nil {
		t.Fatal("initial grant missing")
	}

	// A lost or stale denormalized counter is repaired from the locked grant
	// rows before any further allocation is calculated.
	f.exec("UPDATE quota_periods SET outstanding=0")
	tx, err = f.db.BeginTx(f.ctx, nil)
	must(t, err)
	again, err := AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, now, now.Add(time.Hour))
	must(t, err)
	must(t, tx.Commit())
	if again == nil || !bytes.Equal(again.Id, grant.Id) || again.ReservedUnits != grant.ReservedUnits {
		t.Fatalf("reconciled grant = %+v", again)
	}
	var outstanding uint64
	must(t, f.db.QueryRowContext(f.ctx, "SELECT outstanding FROM quota_periods").Scan(&outstanding))
	if outstanding != grant.ReservedUnits {
		t.Fatalf("reconciled outstanding = %d, want %d", outstanding, grant.ReservedUnits)
	}

	var period []byte
	must(t, f.db.QueryRowContext(f.ctx, "SELECT period_id FROM quota_grants WHERE id=?", grant.Id).Scan(&period))
	conflicting := random(16)
	f.exec(`INSERT INTO quota_grants(id,project_id,entitlement_id,assignment_id,period_id,reserved,consumed,expires_at,state)
 VALUES(?,?,?,?,?,100,0,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,'active')`,
		conflicting, f.project, f.entitlement, f.assignment, period)
	tx, err = f.db.BeginTx(f.ctx, nil)
	must(t, err)
	if _, err = AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, now, now.Add(time.Hour)); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate logical grant error = %v", err)
	}
	must(t, tx.Rollback())

	f.exec("DELETE FROM quota_grants WHERE id=?", conflicting)
	f.exec("UPDATE quota_grants SET id=? WHERE id=?", conflicting, grant.Id)
	tx, err = f.db.BeginTx(f.ctx, nil)
	must(t, err)
	if _, err = AllocateGrantTx(f.ctx, tx, f.assignment, f.entitlement, now, now.Add(time.Hour)); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed grant identity error = %v", err)
	}
	must(t, tx.Rollback())

	// A second assignment cannot reserve the exhausted period, even while the
	// first assignment's reservation has not yet settled through usage.
	tx, err = f.db.BeginTx(f.ctx, nil)
	must(t, err)
	second, err := AllocateGrantTx(f.ctx, tx, random(16), f.entitlement, now, now.Add(time.Hour))
	must(t, err)
	must(t, tx.Commit())
	if second != nil {
		t.Fatalf("oversubscribed second assignment: %+v", second)
	}
}

func TestConcurrentGrantAllocationDoesNotOversubscribe(t *testing.T) {
	f := newFixture(t)
	second := random(16)
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(?,?,?,4,?,1,1,'active')`, second, f.org, f.machine, second)
	assignments := [][]byte{f.assignment, second}
	var results [2]uint64
	var errs [2]error
	start := make(chan struct{})
	ready := make(chan struct{}, len(assignments))
	var wait sync.WaitGroup
	for index := range assignments {
		wait.Add(1)
		go func() {
			defer wait.Done()
			tx, err := f.db.BeginTx(f.ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
			if err != nil {
				errs[index] = err
				return
			}
			// Perform an initial read before racing for the grant, matching
			// compilation transactions that read access state first.
			var organization []byte
			if err = tx.QueryRowContext(f.ctx, "SELECT id FROM organizations WHERE id=?", f.org).Scan(&organization); err != nil {
				_ = tx.Rollback()
				errs[index] = err
				return
			}
			ready <- struct{}{}
			<-start
			grant, err := AllocateGrantTx(f.ctx, tx, assignments[index], f.entitlement, time.Now(), time.Now().Add(time.Hour))
			if err == nil {
				if grant != nil {
					results[index] = grant.ReservedUnits
				}
				err = tx.Commit()
			} else {
				_ = tx.Rollback()
			}
			errs[index] = err
		}()
	}
	for range assignments {
		<-ready
	}
	close(start)
	wait.Wait()
	for _, err := range errs {
		must(t, err)
	}
	granted := 0
	var total uint64
	for _, result := range results {
		if result > 0 {
			granted++
			total += result
		}
	}
	if granted != 1 || total != 200 {
		t.Fatalf("concurrent grants = %d total=%d", granted, total)
	}
	var rows, outstanding uint64
	must(t, f.db.QueryRowContext(f.ctx, "SELECT COUNT(*),SUM(reserved) FROM quota_grants WHERE state='active'").Scan(&rows, &outstanding))
	if rows != 1 || outstanding != 200 {
		t.Fatalf("stored grants=%d reserved=%d", rows, outstanding)
	}
}

func TestGrantRecoveryAndMeteringIsolation(t *testing.T) {
	f := newFixture(t)
	batch := f.batch(1, 10)
	var lines control.UsageLines
	must(t, proto.Unmarshal(batch.Payload, &lines))
	line := lines.Lines[0]
	grant := line.QuotaGrantId
	f.exec("UPDATE quota_grants SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 MINUTE")
	renewed := f.batch(2, 10)
	for _, bad := range []func(*control.UsageLine){
		func(l *control.UsageLine) { l.QuotaGrantId = nil },
		func(l *control.UsageLine) { l.CredentialId = nil },
		func(l *control.UsageLine) { l.ResourceId = random(16) },
		func(l *control.UsageLine) { l.PrincipalId = nil },
	} {
		l := proto.Clone(line).(*control.UsageLine)
		bad(l)
		raw, err := proto.Marshal(&control.UsageLines{Lines: []*control.UsageLine{l}})
		must(t, err)
		sum := sha256.Sum256(raw)
		batch.Payload, batch.PayloadSha256 = raw, sum[:]
		ack, err := New(f.db).Ingest(f.ctx, f.machine, batch)
		must(t, err)
		if ack.Disposition != control.Disposition_QUARANTINE {
			t.Fatal(ack)
		}
	}
	ack, err := New(f.db).Ingest(f.ctx, f.machine, renewed)
	must(t, err)
	if ack.Disposition != control.Disposition_STORED {
		t.Fatal(ack)
	}
	var consumed, outstanding uint64
	must(t, f.db.QueryRow("SELECT g.consumed,p.outstanding FROM quota_grants g JOIN quota_periods p ON g.period_id=p.id WHERE g.id=?", grant).Scan(&consumed, &outstanding))
	if consumed != 10 || outstanding != 190 {
		t.Fatalf("consumed=%d outstanding=%d", consumed, outstanding)
	}
}

func TestCDNRequiresDispatchedSiteRevision(t *testing.T) {
	f := newFixture(t)
	f.exec("UPDATE assignments SET module=3 WHERE id=?", f.assignment)
	op, site := random(16), random(16)
	f.exec(`INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,expires_at,first_epoch)
	VALUES(?,?,?,1,?,X'01',UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,1)`, op, f.machine, f.assignment, random(16))
	f.exec("INSERT INTO cdn_release_sites(operation_id,site_id,project_id,entitlement_id) VALUES(?,?,?,?)", op, site, f.project, f.entitlement)
	now := time.Now()
	report := func(resource []byte, revision uint64, want control.Disposition) {
		raw, err := proto.Marshal(&control.UsageLines{Lines: []*control.UsageLine{{EntitlementId: f.entitlement, ResourceId: resource, Metric: "cdn_request", Quantity: 1}}})
		must(t, err)
		sum := sha256.Sum256(raw)
		ack, err := New(f.db).Ingest(f.ctx, f.machine, &control.UsageBatch{BatchId: random(16), AssignmentId: f.assignment, MeterEpoch: f.assignment, Sequence: 1,
			FromUnixMs: now.Add(-time.Second).UnixMilli(), ToUnixMs: now.UnixMilli(), Payload: raw, PayloadSha256: sum[:], PolicyRevision: revision})
		must(t, err)
		if ack.Disposition != want {
			t.Fatal(ack)
		}
	}
	report(random(16), 1, control.Disposition_QUARANTINE)
	report(site, 2, control.Disposition_QUARANTINE)
	report(site, 1, control.Disposition_STORED)
}

func TestQuotaBreakdownUsesSharedOutstandingIncludingExpiredGrants(t *testing.T) {
	f := newFixture(t)
	service := New(f.db)
	id := hex.EncodeToString(f.entitlement)
	if _, err := service.AdminQuotaBreakdown(f.ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unallocated period: %v", err)
	}
	f.ingest(f.machine, f.batch(1, 30), control.Disposition_STORED)
	f.exec("UPDATE quota_grants SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 DAY")
	f.exec("UPDATE quota_periods SET ceiling=18446744073709551615,outstanding=270")
	got, err := service.AdminQuotaBreakdown(f.ctx, id)
	must(t, err)
	if got.PoolKey != "proxy_transfer" || got.Unit != "bytes" || got.LimitUnits != "18446744073709551615" ||
		got.ConsumedUnits != "30" || got.ReservedUnits != "270" || got.EntitlementReservedUnits != "170" || got.AvailableUnits != "18446744073709551315" {
		t.Fatalf("breakdown %+v", got)
	}
}

func TestMaximumDistinctProxyBatch(t *testing.T) {
	f := newFixture(t)
	f.ctx = t.Context()
	f.db.SetMaxOpenConns(1)
	f.exec("UPDATE plan_items SET policy='{\"quota_bytes\":1000000}'")
	f.exec("INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,policy) SELECT UNHEX(LPAD(HEX(seq),32,'0')),?,?,'subscription',realm_id,'{}' FROM seq_1_to_4096 JOIN proxy_principals p ON p.id=?", f.project, f.entitlement, f.principal)
	f.exec("INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until) SELECT UNHEX(LPAD(HEX(seq),32,'0')),1,UNHEX(LPAD(HEX(seq),32,'0')),X'01',UTC_TIMESTAMP()+INTERVAL 1 DAY FROM seq_1_to_4096")
	b := f.batch(1, 2)
	var base control.UsageLines
	must(t, proto.Unmarshal(b.Payload, &base))
	items := make([]*control.UsageLine, 4096)
	for j := range items {
		id := make([]byte, 16)
		id[14] = byte((j + 1) / 256)
		id[15] = byte(j + 1)
		x := proto.Clone(base.Lines[0]).(*control.UsageLine)
		x.CredentialId = id
		x.PrincipalId = id
		items[j] = x
	}
	raw, err := proto.Marshal(&control.UsageLines{Lines: items})
	must(t, err)
	sum := sha256.Sum256(raw)
	b.Payload, b.PayloadSha256 = raw, sum[:]
	assertMaxBatch(t, f, b, 8192, 8192)
}
func TestMaximumCDNBatch(t *testing.T) {
	f := newFixture(t)
	f.ctx = t.Context()
	f.db.SetMaxOpenConns(1)
	f.exec("UPDATE assignments SET module=3 WHERE id=?", f.assignment)
	op, site := random(16), random(16)
	f.exec("INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,expires_at,first_epoch) VALUES(?,?,?,1,?,X'01',UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,1)", op, f.machine, f.assignment, random(16))
	f.exec("INSERT INTO cdn_release_sites(operation_id,site_id,project_id,entitlement_id) VALUES(?,?,?,?)", op, site, f.project, f.entitlement)

	for i, n := range []int{4096} {
		items := make([]*control.UsageLine, n)
		for j := range items {
			items[j] = &control.UsageLine{EntitlementId: f.entitlement, ResourceId: site, Metric: "cdn_request", Quantity: 1}
		}
		raw, err := proto.Marshal(&control.UsageLines{Lines: items})
		must(t, err)
		sum := sha256.Sum256(raw)
		now := time.Now()
		batch := &control.UsageBatch{BatchId: random(16), AssignmentId: f.assignment, MeterEpoch: f.assignment, Sequence: uint64(i + 1), FromUnixMs: now.Add(-time.Second).UnixMilli(), ToUnixMs: now.UnixMilli(), Payload: raw, PayloadSha256: sum[:], PolicyRevision: 1}

		assertMaxBatch(t, f, batch, 4096, 0)
	}
}

func assertMaxBatch(t *testing.T, f *fixture, batch *control.UsageBatch, total, grants uint64) {
	t.Helper()
	countStatements := func() uint64 {
		var key string
		var n uint64
		must(t, f.db.QueryRow("SHOW SESSION STATUS LIKE 'Com_stmt_execute'").Scan(&key, &n))
		return n
	}
	before := countStatements()
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	ack, err := New(f.db).Ingest(ctx, f.machine, batch)
	elapsed := time.Since(start)
	must(t, err)
	statements := countStatements() - before
	t.Logf("4096 lines: %v prepared executions in %v", statements, elapsed)
	if ack.Disposition != control.Disposition_STORED || statements > 100 {
		t.Fatalf("ack=%v statements=%d", ack, statements)
	}
	f.ingest(f.machine, batch, control.Disposition_DUPLICATE)
	var batches, lines, period, grant uint64
	must(t, f.db.QueryRow(`SELECT (SELECT COUNT(*) FROM usage_batches),(SELECT COUNT(*) FROM usage_lines),
 (SELECT SUM(consumed) FROM quota_periods),(SELECT COALESCE(SUM(consumed),0) FROM quota_grants)`).Scan(&batches, &lines, &period, &grant))
	if batches != 1 || lines != 4096 || period != total || grant != grants {
		t.Fatalf("batches=%d lines=%d period=%d grant=%d", batches, lines, period, grant)
	}
}

func TestBatchesRoundPerLineValidateEveryOwnerAndRollback(t *testing.T) {
	f := newFixture(t)
	b := f.batch(1, 1)
	f.exec(`INSERT INTO rate_windows(id,pool_id,revision,starts_at,ends_at,numerator,denominator)
 SELECT RANDOM_BYTES(16),id,1,UTC_TIMESTAMP(6)-INTERVAL 1 DAY,UTC_TIMESTAMP(6)+INTERVAL 1 DAY,1,2 FROM quota_pools`)
	var decoded control.UsageLines
	must(t, proto.Unmarshal(b.Payload, &decoded))
	other := proto.Clone(decoded.Lines[0]).(*control.UsageLine)
	decoded.Lines = append(decoded.Lines, other)
	send := func(want control.Disposition) {
		t.Helper()
		raw, err := proto.Marshal(&decoded)
		must(t, err)
		digest := sha256.Sum256(raw)
		b.Payload, b.PayloadSha256 = raw, digest[:]
		f.ingest(f.machine, b, want)
	}
	other.CredentialGeneration = 2
	send(control.Disposition_QUARANTINE)
	other.CredentialGeneration = 1
	other.EndpointId = random(16)
	send(control.Disposition_QUARANTINE)
	other.EndpointId = nil
	other.Quantity, other.DownloadBytes = 400, 400
	send(control.Disposition_QUARANTINE)
	other.Quantity, other.DownloadBytes = 1, 1
	send(control.Disposition_STORED)
	send(control.Disposition_DUPLICATE)
	var batches, lines, charged uint64
	must(t, f.db.QueryRow("SELECT (SELECT COUNT(*) FROM usage_batches),(SELECT COUNT(*) FROM usage_lines),(SELECT consumed FROM quota_grants)").Scan(&batches, &lines, &charged))
	if batches != 1 || lines != 2 || charged != 2 {
		t.Fatalf("batches=%d lines=%d charged=%d", batches, lines, charged)
	}
}

func TestConcurrentAssignmentsLockReversedCDNMetricsOnce(t *testing.T) {
	f := newFixture(t)
	other := f.otherAssignment()
	f.exec("UPDATE assignments SET module=3")
	site := random(16)
	batches := make([]*control.UsageBatch, 2)
	for i, assignment := range [][]byte{f.assignment, other} {
		op := random(16)
		machine := f.machine
		if i == 1 {
			machine = other
		}
		f.exec(`INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,expires_at,first_epoch)
 VALUES(?,?,?,1,?,X'01',UTC_TIMESTAMP(6)+INTERVAL 1 HOUR,1)`, op, machine, assignment, random(16))
		f.exec("INSERT INTO cdn_release_sites(operation_id,site_id,project_id,entitlement_id) VALUES(?,?,?,?)", op, site, f.project, f.entitlement)
		lines := []*control.UsageLine{
			{EntitlementId: f.entitlement, ResourceId: site, Metric: "cdn_request", Quantity: 3},
			{EntitlementId: f.entitlement, ResourceId: site, Metric: "cdn_delivery", Quantity: 7, DownloadBytes: 7},
		}
		if i == 1 {
			lines[0], lines[1] = lines[1], lines[0]
		}
		raw, err := proto.Marshal(&control.UsageLines{Lines: lines})
		must(t, err)
		digest := sha256.Sum256(raw)
		now := time.Now().UnixMilli()
		batches[i] = &control.UsageBatch{BatchId: random(16), AssignmentId: assignment, MeterEpoch: assignment, Sequence: 1, FromUnixMs: now - 1, ToUnixMs: now, Payload: raw, PayloadSha256: digest[:], PolicyRevision: 1}
	}
	wait := make(chan error, 2)
	for i, machine := range [][]byte{f.machine, other} {
		go func() {
			ack, err := New(f.db).Ingest(f.ctx, machine, batches[i])
			if err == nil && ack.Disposition != control.Disposition_STORED {
				err = ErrConflict
			}
			wait <- err
		}()
	}
	for range 2 {
		must(t, <-wait)
	}
	var n uint64
	must(t, f.db.QueryRow("SELECT SUM(consumed) FROM quota_periods").Scan(&n))
	if n != 20 {
		t.Fatalf("concurrent charges %d", n)
	}
	service := New(f.db)
	var after string
	seen := map[string]bool{}
	for range 4 {
		page, err := service.AdminUsage(f.ctx, "cdn_", after, 1)
		must(t, err)
		if len(page) != 1 || seen[page[0].Cursor] {
			t.Fatalf("unstable admin page %+v", page)
		}
		after = page[0].Cursor
		seen[after] = true
	}
}
