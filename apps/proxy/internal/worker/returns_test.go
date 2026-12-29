package worker

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestGrantReturnAfterFinalUsageAndRestart(t *testing.T) {
	target, stop := sbEcho(t)
	defer stop()
	for _, kind := range []string{"forward", "singbox"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, target)
			w := f.open()
			plan := f.plan(1, 1, hash(t, "expires"))
			port := sbFreePort(t)
			const uuid = "11111111-1111-4111-8111-111111111111"
			if kind == "singbox" {
				plan = sbPlan(f, 1, 1, port, uuid)
			}
			grant := plan.Access.Grants[0]
			grant.ReservedUnits = 4096
			deadline := time.Now().Add(time.Minute).Truncate(time.Millisecond)
			grant.ValidUntilMs = deadline.UnixMilli()
			applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
			if kind == "singbox" {
				local := sbFreePort(t)
				_, stopClient := sbClient(t, local, port, uuid)
				defer stopClient()
				c, err := sbSocksDial(local, mustPort(t, target))
				must(t, err)
				must(t, sbEchoRoundTrip(c, "echo"))
				c.Close()
			} else {
				c := f.requestHTTP("CONNECT", target, "expires", 200)
				must(t, sbEchoRoundTrip(c, "echo"))
				c.Close()
			}
			waitActive(t, w, hex.EncodeToString(f.principal), 0)
			w.mu.Lock()
			err := w.captureUsageLocked(deadline.Add(200 * time.Millisecond))
			w.mu.Unlock()
			must(t, err)
			items, err := w.usage.pending()
			must(t, err)
			if len(items) != 2 || items[0].Sequence != 1 || items[1].Sequence != 2 ||
				!bytes.Equal(items[0].MeterEpoch, items[1].MeterEpoch) {
				t.Fatalf("usage and return order incorrect: %v", items)
			}
			var usage, proof control.UsageLines
			must(t, proto.Unmarshal(items[0].Payload, &usage))
			must(t, proto.Unmarshal(items[1].Payload, &proof))
			if len(usage.Lines) != 1 || !bytes.Equal(usage.Lines[0].PeriodId, grant.PeriodId) ||
				usage.Lines[0].Quantity != 8 || len(proof.Lines) != 0 || len(proof.GrantReturns) != 1 {
				t.Fatalf("terminal accounting mismatch %v / %v", &usage, &proof)
			}
			r := proof.GrantReturns[0]
			if !bytes.Equal(r.GrantId, grant.Id) || !bytes.Equal(r.EntitlementId, grant.EntitlementId) ||
				!bytes.Equal(r.PeriodId, grant.PeriodId) || r.ValidUntilMs != grant.ValidUntilMs ||
				r.RemainingUnits != grant.ReservedUnits-8 {
				t.Fatalf("return = %v", r)
			}
			w.Close()
			restarted, err := Open(f.dir, f.target)
			must(t, err)
			defer restarted.Close()
			if restarted.quotas[[16]byte(grant.Id)].Take(1) {
				t.Fatal("sealed quota reopened on restart with an earlier clock")
			}
			restarted.mu.Lock()
			err = restarted.captureUsageLocked(deadline.Add(time.Second))
			restarted.mu.Unlock()
			must(t, err)
			pending, err := restarted.usage.pending()
			must(t, err)
			if len(pending) != 2 || !proto.Equal(pending[0], items[0]) || !proto.Equal(pending[1], items[1]) {
				t.Fatal("restart did not retain the original usage and return proof")
			}
		})
	}
}

func TestGrantReturnRetriesDiskFailureAndSkipsUncertainBalances(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w := f.open()
	plan := f.plan(1, 1, nil)
	deadline := time.UnixMilli(plan.Access.Grants[0].ValidUntilMs)
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	w.mu.Lock()
	dir := w.usage.dir
	w.usage.dir = filepath.Join(dir, "missing")
	err := w.captureUsageLocked(deadline)
	w.usage.dir = dir
	w.mu.Unlock()
	if err == nil || w.usage.nextSeq != 1 {
		t.Fatal("lost the retry after a failed return spool write")
	}
	w.mu.Lock()
	err = w.captureUsageLocked(deadline.Add(time.Second))
	w.mu.Unlock()
	must(t, err)
	items, err := w.usage.pending()
	must(t, err)
	if len(items) != 1 || items[0].Sequence != 1 {
		t.Fatalf("retry did not issue exactly one terminal batch: %v", items)
	}
	w.Close()

	f = newFixture(t, "127.0.0.1:18093")
	w = f.open()
	plan = f.plan(1, 1, nil)
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	w.Close()
	next, err := Open(f.dir, f.target)
	must(t, err)
	next.mu.Lock()
	err = next.captureUsageLocked(time.UnixMilli(plan.Access.Grants[0].ValidUntilMs))
	next.mu.Unlock()
	must(t, err)
	items, err = next.usage.pending()
	must(t, err)
	if len(items) != 0 {
		t.Fatal("asserted a final balance for a grant inherited from a different process")
	}
	next.Close()
	must(t, os.Remove(filepath.Join(f.dir, quotaFile)))
	if reopened, err := Open(f.dir, f.target); err == nil {
		reopened.Close()
		t.Fatal("lost ledger replenished an existing snapshot")
	}
}
