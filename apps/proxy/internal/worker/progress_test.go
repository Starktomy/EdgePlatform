package worker

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/spool"
)

func TestUsageRenameBeforeQuotaProgress(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w := f.open()
	plan := f.plan(1, 1, hash(t, "metered"))
	grant := plan.Access.Grants[0]
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	a := w.config.users["test"]
	writer := countingWriter{quota: a.quota, writer: new(bytes.Buffer), counter: w.usage.counter(usageKeyForAccount(a)), ctx: t.Context()}
	if n, err := writer.Write([]byte("abcd")); err != nil || n != 4 {
		t.Fatal(n, err)
	}
	ledgerBefore, err := os.ReadFile(filepath.Join(f.dir, quotaFile))
	must(t, err)
	w.mu.Lock()
	// Simulate a failed checkpoint after the batch rename. The failed
	// debit must be neither uploaded nor made available for reuse.
	w.quotaLedger.dir = filepath.Join(f.dir, "missing")
	err = w.captureUsageLocked(time.Now())
	w.quotaLedger.dir = f.dir
	w.mu.Unlock()
	if err == nil || w.usage.index.Len() != 0 || len(w.usage.staged) != 1 || a.quota.Take(1) {
		t.Fatal("uncommitted batch published or quota reopened")
	}
	b := w.usage.staged[0]
	onDisk, err := newUsageStore(f.dir, time.Now())
	must(t, err)
	pending, err := onDisk.pending()
	must(t, err)
	if len(pending) != 1 || !bytes.Equal(pending[0].BatchId, b.BatchId) {
		t.Fatal("missing write-ahead batch")
	}
	for range 2 {
		recovered, err := newQuotaLedger(f.dir, onDisk, time.Now())
		must(t, err)
		if recovered.sequence != 1 || recovered.grants[[16]byte(grant.Id)].Remaining != grant.ReservedUnits-4 {
			t.Fatal("replayed incomplete debit more or less than once")
		}
	}
	w.mu.Lock()
	err = w.captureUsageLocked(time.Now())
	w.mu.Unlock()
	must(t, err)
	pending, err = w.usage.pending()
	must(t, err)
	if len(pending) != 1 || !bytes.Equal(pending[0].BatchId, b.BatchId) || w.usage.blocked.Load() {
		t.Fatal("retry changed batch or did not resume")
	}
	ledgerAfter, err := os.ReadFile(filepath.Join(f.dir, quotaFile))
	must(t, err)
	if !bytes.Equal(ledgerBefore, ledgerAfter) {
		t.Fatal("high frequency debit rewrote the full ledger")
	}
	must(t, w.usage.acknowledge(b.BatchId, control.Disposition_STORED))
	w.Close()
	next, err := Open(f.dir, f.target)
	must(t, err)
	defer next.Close()
	if next.usage.nextSeq != 2 || next.quotas[[16]byte(grant.Id)].Remaining() != grant.ReservedUnits-4 {
		t.Fatal("acknowledgement lost debit or reused sequence")
	}
}

func TestUsageBacklogAndCorruptMember(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w := f.open()
	plan := f.plan(1, 1, hash(t, "metered"))
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	a := w.config.users["test"]
	writer := countingWriter{quota: a.quota, writer: new(bytes.Buffer), counter: w.usage.counter(usageKeyForAccount(a)), ctx: t.Context()}
	for n := 0; n < spool.PageCount+4; n++ {
		_, err := writer.Write([]byte("a"))
		must(t, err)
		w.mu.Lock()
		err = w.captureUsageLocked(time.Now())
		w.mu.Unlock()
		must(t, err)
	}
	batch, err := w.usage.pending()
	must(t, err)
	if len(batch) != spool.PageCount {
		t.Fatalf("page size %d", len(batch))
	}
	must(t, os.WriteFile(filepath.Join(w.usage.dir, hex.EncodeToString(batch[1].BatchId)+".batch"), []byte("bad data"), 0600))
	w.Close()
	next, err := Open(f.dir, f.target)
	must(t, err)
	defer next.Close()
	if next.usage.index.Isolated() != 1 || next.usage.nextSeq != spool.PageCount+5 {
		t.Fatal("lost corruption evidence or sequence")
	}
	want := uint64(1)
	for next.usage.index.Len() > 0 {
		page, err := next.usage.pending()
		must(t, err)
		if len(page) == 0 {
			t.Fatal("healthy backlog did not drain")
		}
		for _, b := range page {
			if want == 2 {
				want++
			}
			if b.Sequence != want {
				t.Fatalf("wrong pending sequence: %d, want %d", b.Sequence, want)
			}
			must(t, next.usage.acknowledge(b.BatchId, control.Disposition_DUPLICATE))
			want++
		}
	}
	if want != spool.PageCount+5 {
		t.Fatal("remaining sequence lost")
	}
}

func TestQuotaCompactsOverMultipleBillingPeriods(t *testing.T) {
	dir := t.TempDir()
	epoch := id()
	l, err := newQuotaLedger(dir, nil, time.Now())
	must(t, err)
	old := time.Date(2026, time.November, 1, 0, 0, 0, 0, time.UTC)
	var first quotaGrantPlan
	for cycle := 0; cycle < 3; cycle++ {
		// Includes both fully consumed and partially returned grants.
		start := old.AddDate(0, cycle, 0)
		plans := make([]quotaGrantPlan, maxQuotaGrantCount/2+1)
		for j := range plans {
			p := &plans[j]
			binary.BigEndian.PutUint64(p.id[:8], uint64(1+j+cycle*len(plans)))
			p.entitlement = p.id
			p.period[0] = byte(cycle + 1)
			p.remaining = uint64(j % 2)
			p.until = start.AddDate(0, 1, 0).UnixMilli()
		}
		if cycle == 0 {
			first = plans[0]
		}
		must(t, l.commitPlans(plans, nil, epoch, 0, start))
		if len(l.grants) != len(plans) {
			t.Fatalf("retained old cycle at %d: %d", cycle, len(l.grants))
		}
		for _, p := range plans {
			record := l.grants[p.id]
			if record.Remaining > 0 {
				record.SealedUntil = p.until
			}
			l.grants[p.id] = record
		}
	}
	l, err = newQuotaLedger(dir, nil, old)
	must(t, err)
	if l.closedBefore != old.AddDate(0, 2, 0).UnixMilli() {
		t.Fatal("lost authoritative fence")
	}
	_, err = l.prepare([]*access.Grant{{Id: first.id[:], PeriodId: first.period[:], EntitlementId: first.entitlement[:], ValidUntilMs: first.until, ReservedUnits: 100}}, false)
	if err != errStale {
		t.Fatal("recycled old grant after clock rollback", err)
	}
}

func TestCommitQuotasRetainsPendingUsageCounters(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w := f.open()
	pw := hash(t, "metered")
	plan1 := f.plan(1, 1, pw)
	grant1 := [16]byte(plan1.Access.Grants[0].Id)
	applySnapshot(t, w, f.request(plan1), control.ResultState_VERIFIED)
	a := w.config.users["test"]
	key := usageKeyForAccount(a)

	plan2 := f.plan(2, 1, pw)
	plan2.Access.Grants[0].Id = id()
	applySnapshot(t, w, f.request(plan2), control.ResultState_VERIFIED)

	w.mu.Lock()
	// Simulate unspooled usage counters on retired grant1 before captureUsageLocked.
	w.usage.counter(key).addUpload(128)
	delete(w.returns, grant1)
	err := w.commitQuotasLocked(w.config, time.Now())
	_, retained := w.quotas[grant1]
	_, counterKept := w.usage.counters[key]
	w.mu.Unlock()
	must(t, err)
	if !retained || !counterKept {
		t.Fatalf("dropped pending grant or counter during compaction: retained=%v counterKept=%v", retained, counterKept)
	}

	w.mu.Lock()
	must(t, w.captureUsageLocked(time.Now()))
	must(t, w.commitQuotasLocked(w.config, time.Now()))
	_, stillRetained := w.quotas[grant1]
	_, counterAfterFlush := w.usage.counters[key]
	w.mu.Unlock()
	if stillRetained || counterAfterFlush {
		t.Fatalf("failed to retire flushed grant: retained=%v counter=%v", stillRetained, counterAfterFlush)
	}
}

func TestLoadProgressAllowsCombinedLegacyAndActiveCap(t *testing.T) {
	dir := t.TempDir()
	epoch := id()
	l := &quotaLedger{
		dir:       dir,
		epoch:     [16]byte(epoch),
		hasEpoch:  true,
		sequence:  1,
		grants:    make(map[[16]byte]quotaRecord, maxQuotaGrantCount+1),
		progress:  make(map[string]quotaDelta),
		inherited: make(map[[16]byte]bool),
	}
	balances := make(map[string]quotaDelta, maxQuotaGrantCount+1)
	for i := 0; i < maxQuotaGrantCount+1; i++ {
		var gid [16]byte
		binary.BigEndian.PutUint64(gid[:8], uint64(i+1))
		l.grants[gid] = quotaRecord{
			Entitlement: hex.EncodeToString(gid[:]),
			Period:      hex.EncodeToString(gid[:]),
			Remaining:   100,
			UpdatedAt:   1,
		}
		balances[hex.EncodeToString(gid[:])] = quotaDelta{Remaining: 90}
	}
	raw, err := json.Marshal(quotaProgress{
		Epoch:    hex.EncodeToString(epoch),
		Sequence: 2,
		Balances: balances,
	})
	must(t, err)
	must(t, writeQuotaFile(dir, quotaProgressFile, raw))
	must(t, l.loadProgress())
	if l.sequence != 2 || len(l.progress) != maxQuotaGrantCount+1 {
		t.Fatalf("unexpected progress state: seq=%d len=%d", l.sequence, len(l.progress))
	}
}
