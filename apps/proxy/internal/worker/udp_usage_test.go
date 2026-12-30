package worker

import (
	"errors"
	"io"
	"testing"

	"edge.local/platform/apps/proxy/internal/limits"
)

type errWriter struct{ err error }

func (w errWriter) Write([]byte) (int, error) { return 0, w.err }

func TestDatagramQuotaMatchesUsage(t *testing.T) {
	c := &connection{ctx: t.Context(), meter: &usageCounter{}, rate: limits.NewRateLimiter(100000)}
	quota := limits.NewQuota(1000)
	if err := writeUDPDatagram(c, quota, io.Discard, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if c.meter.upload.Load() != 1000-quota.Remaining() {
		t.Errorf("usage=%d deducted=%d local balance=%d ledger balance=%d", c.meter.upload.Load(), 1000-quota.Remaining(), quota.Remaining(), 1000-c.meter.upload.Load())
	}
}

func TestZeroByteDatagramRejectedWhenQuotaExhausted(t *testing.T) {
	c := &connection{ctx: t.Context(), meter: &usageCounter{}, rate: limits.NewRateLimiter(100000)}
	quota := limits.NewQuota(0)
	if err := writeUDPDatagram(c, quota, io.Discard, nil); !errors.Is(err, errQuotaExceeded) {
		t.Fatalf("err = %v, want %v", err, errQuotaExceeded)
	}
}

func TestZeroByteDatagramErrorRefundsRateCharge(t *testing.T) {
	limiter := limits.NewRateLimiter(28)
	c := &connection{ctx: t.Context(), meter: &usageCounter{}, rate: limiter}
	quota := limits.NewQuota(100)
	wantErr := errors.New("send failed")
	if err := writeUDPDatagram(c, quota, errWriter{err: wantErr}, nil); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	if err := limiter.Wait(t.Context(), 28); err != nil {
		t.Fatalf("rate charge was not refunded: %v", err)
	}
}
