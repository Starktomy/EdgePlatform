package limits

import (
	"sync"
	"testing"
	"time"
)

func TestQuotaSealRejectsRacingChargesAndStaleExtensions(t *testing.T) {
	q := NewQuota(1000)
	until := time.Now().Add(time.Hour)
	q.Install(1000, until.UnixMilli())
	if _, ok := q.Seal(until.UnixMilli(), time.Now()); ok {
		t.Fatal("active grant sealed early")
	}
	if !q.Take(5) {
		t.Fatal("valid debit rejected")
	}
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() { q.Take(1) })
	}
	held, ok := q.Seal(until.UnixMilli(), until)
	group.Wait()
	if !ok || held > 995 || held < 963 || q.Remaining() != held {
		t.Fatalf("seal raced a debit: %d / %d", held, q.Remaining())
	}
	q.Refund(5)
	q.Install(1000, until.UnixMilli())
	if q.Take(1) || q.Remaining() != held {
		t.Fatal("stale authorization changed a sealed balance")
	}
	q.Install(1000, until.Add(time.Minute).UnixMilli())
	if !q.Take(1) || q.Remaining() != held-1 {
		t.Fatal("renewal did not preserve the local balance")
	}
	if _, ok := q.Seal(until.UnixMilli(), until); ok {
		t.Fatal("accepted superseded seal")
	}
	expired := NewQuota(1)
	expired.Install(1, time.Now().Add(-time.Second).UnixMilli())
	if expired.Take(1) {
		t.Fatal("expired grant admitted a transfer")
	}
}

func TestQuotaSealWaitsForAllTransfers(t *testing.T) {
	q := NewQuota(10)
	until := time.Now().Add(time.Minute)
	q.Install(10, until.UnixMilli())
	first, ok := q.Reserve(4)
	if !ok {
		t.Fatal("first reservation")
	}
	second, ok := q.Reserve(6)
	if !ok {
		t.Fatal("second reservation")
	}
	if _, ready := q.Seal(until.UnixMilli(), until); ready {
		t.Fatal("pending quota finalized")
	}
	first.Finish(2)
	first.Finish(0)
	if _, ok := q.Reserve(1); ok {
		t.Fatal("admitted new bytes during seal")
	}
	if _, ready := q.Seal(until.UnixMilli(), until); ready {
		t.Fatal("second reservation forgotten")
	}
	second.Finish(0)
	if balance, ready := q.Seal(until.UnixMilli(), until); !ready || balance != 8 {
		t.Fatalf("balance=%d ready=%v", balance, ready)
	}
}
