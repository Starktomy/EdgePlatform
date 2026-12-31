package metering

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func (f *fixture) allocate(assignment []byte, now, until time.Time) *access.Grant {
	f.t.Helper()
	tx, err := f.db.BeginTx(f.ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	must(f.t, err)
	defer tx.Rollback()
	grant, err := AllocateGrantTx(f.ctx, tx, assignment, f.entitlement, now, until)
	must(f.t, err)
	must(f.t, tx.Commit())
	return grant
}

func (f *fixture) otherAssignment() []byte {
	other := random(16)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'other','east','online',1,'[]')`, other, f.org)
	f.exec(`INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(?,?,?,4,?,1,1,'active')`, other, f.org, other, other)
	return other
}

func (f *fixture) checkBalance(period []byte, used, held uint64) {
	f.t.Helper()
	var a, b uint64
	must(f.t, f.db.QueryRow("SELECT consumed,outstanding FROM quota_periods WHERE id=?", period).Scan(&a, &b))
	if a != used || b != held {
		f.t.Fatalf("consumed=%d held=%d, expected %d/%d", a, b, used, held)
	}
}

func (f *fixture) report(grant *access.Grant, remaining uint64, seq uint64) *control.UsageBatch {
	f.t.Helper()
	payload, err := proto.Marshal(&control.UsageLines{GrantReturns: []*control.GrantReturn{{
		GrantId: grant.Id, PeriodId: grant.PeriodId, EntitlementId: grant.EntitlementId,
		ValidUntilMs: grant.ValidUntilMs, RemainingUnits: remaining,
	}}})
	must(f.t, err)
	sum := sha256.Sum256(payload)
	return &control.UsageBatch{
		BatchId: random(16), AssignmentId: f.assignment, MeterEpoch: random(16), Sequence: seq,
		FromUnixMs: grant.ValidUntilMs, ToUnixMs: grant.ValidUntilMs + 1000, Payload: payload,
		PayloadSha256: sum[:], PolicyRevision: 1,
	}
}

func (f *fixture) ingest(machine []byte, batch *control.UsageBatch, want control.Disposition) {
	f.t.Helper()
	ack, err := New(f.db).Ingest(f.ctx, machine, batch)
	must(f.t, err)
	if ack.Disposition != want {
		f.t.Fatalf("usage disposition = %v, expected %v", ack.Disposition, want)
	}
}

func TestGrantReturnRequiresCompleteUsageBeforeReassignment(t *testing.T) {
	f := newFixture(t)
	other := f.otherAssignment()
	// Use a fixed past date to avoid a wall-clock month boundary.
	now := time.Date(2025, 11, 10, 0, 0, 0, 0, time.UTC)
	deadline := now.Add(time.Hour)
	grant := f.allocate(f.assignment, now, deadline)
	if grant.GetReservedUnits() != 200 {
		t.Fatal(grant)
	}
	if second := f.allocate(other, deadline.Add(time.Minute), deadline.Add(time.Hour)); second != nil {
		t.Fatal("unreported expired balance reallocated")
	}
	proof := f.report(grant, 153, 2)
	f.ingest(other, proof, control.Disposition_QUARANTINE)
	f.ingest(f.machine, proof, control.Disposition_STORED)
	f.ingest(f.machine, proof, control.Disposition_DUPLICATE)
	f.checkBalance(grant.PeriodId, 0, 200)
	if second := f.allocate(other, deadline.Add(time.Minute), deadline.Add(time.Hour)); second != nil {
		t.Fatal("missing final usage did not block settlement")
	}

	usage := proto.Clone(proof).(*control.UsageBatch)
	usage.BatchId, usage.Sequence = random(16), 1
	usage.FromUnixMs, usage.ToUnixMs = deadline.UnixMilli()-500, deadline.UnixMilli()+500
	payload, err := proto.Marshal(&control.UsageLines{Lines: []*control.UsageLine{{
		PrincipalId: f.principal, EntitlementId: f.entitlement, CredentialId: f.credential,
		QuotaGrantId: grant.Id, PeriodId: grant.PeriodId, CredentialGeneration: 1, ResourceId: f.assignment,
		Metric: "proxy_transfer", UploadBytes: 17, DownloadBytes: 30, Quantity: 47,
	}}})
	must(t, err)
	sum := sha256.Sum256(payload)
	usage.Payload, usage.PayloadSha256 = payload, sum[:]
	late := proto.Clone(usage).(*control.UsageBatch)
	late.FromUnixMs = deadline.UnixMilli()
	f.ingest(f.machine, late, control.Disposition_QUARANTINE)
	f.ingest(f.machine, usage, control.Disposition_STORED)
	f.ingest(f.machine, usage, control.Disposition_DUPLICATE)
	otherGrant := f.allocate(other, deadline.Add(time.Minute), deadline.Add(time.Hour))
	if otherGrant.GetReservedUnits() != 153 {
		t.Fatalf("new grant = %v", otherGrant)
	}
	f.checkBalance(grant.PeriodId, 47, 153)
	f.ingest(f.machine, proof, control.Disposition_DUPLICATE)
	late = proto.Clone(usage).(*control.UsageBatch)
	late.BatchId, late.Sequence = random(16), 3
	f.ingest(f.machine, late, control.Disposition_QUARANTINE)

	// After a second retirement, the original machine must receive a new ID.
	otherProof := f.report(otherGrant, 153, 1)
	otherProof.AssignmentId = other
	f.ingest(other, otherProof, control.Disposition_STORED)
	f.checkBalance(grant.PeriodId, 47, 0)
	next := f.allocate(f.assignment, deadline.Add(2*time.Hour), deadline.Add(3*time.Hour))
	if next.GetReservedUnits() != 153 || bytes.Equal(grant.Id, next.Id) {
		t.Fatalf("unexpected successor %v", next)
	}
	retry := f.allocate(f.assignment, deadline.Add(2*time.Hour), deadline.Add(3*time.Hour))
	if !proto.Equal(next, retry) {
		t.Fatal("publication retry created a second reservation")
	}
	f.checkBalance(grant.PeriodId, 47, 153)
}

func TestGrantReturnRejectsConflictsAndIgnoresSupersededExpiry(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2025, 11, 10, 0, 0, 0, 0, time.UTC)
	grant := f.allocate(f.assignment, now, now.Add(time.Minute))
	newer := f.allocate(f.assignment, now, now.Add(time.Hour))
	f.ingest(f.machine, f.report(grant, 200, 1), control.Disposition_STORED)
	f.checkBalance(grant.PeriodId, 0, 200)
	f.ingest(f.machine, f.report(newer, 201, 1), control.Disposition_QUARANTINE)
	f.ingest(f.machine, f.report(newer, 199, 1), control.Disposition_STORED)
	f.ingest(f.machine, f.report(newer, 200, 1), control.Disposition_QUARANTINE)
	f.checkBalance(grant.PeriodId, 0, 200)
	if again := f.allocate(f.assignment, now.Add(2*time.Hour), now.Add(3*time.Hour)); again != nil {
		t.Fatal("unreconciled grant was renewed")
	}
	var count int
	must(t, f.db.QueryRow("SELECT COUNT(*) FROM quota_grant_returns WHERE settled_at IS NULL").Scan(&count))
	if count != 1 {
		t.Fatal("unconfirmed usage must remain pending")
	}
}

func TestGrantReturnWaitsForDatabaseTime(t *testing.T) {
	f := newFixture(t)
	now := time.Now().UTC()
	grant := f.allocate(f.assignment, now, now.Add(time.Minute))
	f.ingest(f.machine, f.report(grant, 200, 1), control.Disposition_STORED)
	f.checkBalance(grant.PeriodId, 0, 200)
}

func TestExhaustedGrantRequiresContinuousDebitsForSuccessor(t *testing.T) {
	f := newFixture(t)
	first := f.batch(1, 100)
	last := f.batch(2, 100)
	last.MeterEpoch = first.MeterEpoch
	f.ingest(f.machine, last, control.Disposition_STORED)
	var grant, period []byte
	must(t, f.db.QueryRow("SELECT id,period_id FROM quota_grants").Scan(&grant, &period))
	f.exec("UPDATE quota_periods SET ceiling=400")
	f.exec("UPDATE quota_grants SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 MICROSECOND")
	// Simulate a stale denormalized counter. Neither expiry nor an incomplete
	// checkpoint is sufficient to issue a replacement.
	f.exec("UPDATE quota_grants SET consumed=200")
	now := time.Now().UTC()
	if g := f.allocate(f.assignment, now, now.Add(time.Hour)); g != nil {
		t.Fatalf("premature replacement %+v", g)
	}
	f.exec("UPDATE quota_grants SET consumed=100")
	f.exec("UPDATE quota_periods SET outstanding=100")
	f.ingest(f.machine, first, control.Disposition_STORED)
	f.ingest(f.machine, last, control.Disposition_DUPLICATE)
	g := f.allocate(f.assignment, now, now.Add(time.Hour))
	if g.GetReservedUnits() != 200 || bytes.Equal(g.GetId(), grant) {
		t.Fatalf("replacement %+v", g)
	}
	var state string
	must(t, f.db.QueryRow("SELECT state FROM quota_grants WHERE id=?", grant).Scan(&state))
	if state != "settled" {
		t.Fatalf("exhausted grant state %q", state)
	}
	f.checkBalance(period, 200, 200)
	replay := proto.Clone(last).(*control.UsageBatch)
	replay.BatchId, replay.Sequence = random(16), 3
	f.ingest(f.machine, replay, control.Disposition_QUARANTINE)
	f.checkBalance(period, 200, 200)
}
