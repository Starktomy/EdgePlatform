package worker

import (
	"io"
	"testing"

	"edge.local/platform/apps/proxy/internal/limits"
)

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
