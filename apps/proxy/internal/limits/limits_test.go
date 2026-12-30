package limits

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestTableEnforcesConnectionAndDeviceLimits(t *testing.T) {
	table := NewTable()
	policy := Policy{MaxConnections: 2, MaxDevices: 1}
	first := netip.MustParseAddr("192.0.2.10")
	second := netip.MustParseAddr("192.0.2.11")

	releaseOne, err := table.Acquire("account", policy, first, func() {})
	if err != nil {
		t.Fatal(err)
	}
	releaseTwo, err := table.Acquire("account", policy, first, func() {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = table.Acquire("account", policy, first, func() {}); !errors.Is(err, ErrConnectionLimit) {
		t.Fatalf("third connection error = %v", err)
	}
	releaseOne()
	releaseOne()
	if _, err = table.Acquire("account", policy, second, func() {}); !errors.Is(err, ErrDeviceLimit) {
		t.Fatalf("second device error = %v", err)
	}
	releaseTwo()
	third, err := table.Acquire("account", policy, second, func() {})
	if err != nil {
		t.Fatal(err)
	}
	third()
	if active := table.Active("account"); active != 0 {
		t.Fatalf("active after release = %d", active)
	}
}

func TestTableEnforcesSourcePrefixes(t *testing.T) {
	table := NewTable()
	policy := Policy{Sources: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	if _, err := table.Acquire("account", policy, netip.MustParseAddr("198.51.100.1"), func() {}); !errors.Is(err, ErrSourceDenied) {
		t.Fatalf("outside source error = %v", err)
	}
	release, err := table.Acquire("account", policy, netip.MustParseAddr("203.0.113.9"), func() {})
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestTableCoordinatesRemoteLeaseAndRollsBackLocalAdmission(t *testing.T) {
	table := NewTable()
	policy := Policy{MaxConnections: 1}
	var acquired, released int
	table.SetLeaseAcquirer(func(string, netip.Addr, Binding, bool, func()) (func(), error) {
		acquired++
		return func() { released++ }, nil
	})
	closeLease, err := table.Acquire("account", policy, netip.MustParseAddr("192.0.2.10"), func() {})
	if err != nil {
		t.Fatal(err)
	}
	if acquired != 1 || table.Active("account") != 1 {
		t.Fatalf("remote admission = %d, local active = %d", acquired, table.Active("account"))
	}
	if _, err = table.Acquire("account", policy, netip.MustParseAddr("192.0.2.10"), func() {}); !errors.Is(err, ErrConnectionLimit) {
		t.Fatalf("local limit was bypassed: %v", err)
	}
	closeLease()
	if released != 1 || table.Active("account") != 0 {
		t.Fatalf("release = %d, local active = %d", released, table.Active("account"))
	}
	table.SetLeaseAcquirer(func(string, netip.Addr, Binding, bool, func()) (func(), error) {
		return nil, errors.New("control unavailable")
	})
	if _, err = table.Acquire("account", policy, netip.MustParseAddr("192.0.2.10"), func() {}); err == nil || table.Active("account") != 0 {
		t.Fatalf("failed remote admission left local slot: err=%v active=%d", err, table.Active("account"))
	}
}

func TestRateLimiterUsesConnectionLocalCredit(t *testing.T) {
	now := time.Unix(1, 0)
	var waits []time.Duration
	limiter := newRateLimiter(8000, func() time.Time { return now }, func(_ context.Context, delay time.Duration) error {
		waits = append(waits, delay)
		now = now.Add(delay)
		return nil
	})
	if err := limiter.Wait(context.Background(), 600); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 0 {
		t.Fatalf("initial burst waited for %v", waits)
	}
	if err := limiter.Wait(context.Background(), 600); err != nil {
		t.Fatal(err)
	}
	if len(waits) != 1 || waits[0] < 150*time.Millisecond || waits[0] > 250*time.Millisecond {
		t.Fatalf("waits = %v", waits)
	}

	other := newRateLimiter(8000, func() time.Time { return now }, func(_ context.Context, delay time.Duration) error {
		t.Fatalf("independent limiter unexpectedly waited %v", delay)
		return nil
	})
	if err := other.Wait(context.Background(), 500); err != nil {
		t.Fatal(err)
	}
}

func TestRateLimiterWriteSplitsChunksAndRefundsPartial(t *testing.T) {
	now := time.Unix(1, 0)
	var waits []time.Duration
	limiter := newRateLimiter(8000, func() time.Time { return now }, func(_ context.Context, delay time.Duration) error {
		waits = append(waits, delay)
		now = now.Add(delay)
		return nil
	})
	var output bytes.Buffer
	n, err := limiter.Write(context.Background(), &output, bytes.Repeat([]byte{'x'}, 1500))
	if err != nil || n != 1500 || output.Len() != 1500 {
		t.Fatalf("write = %d, output=%d, err=%v", n, output.Len(), err)
	}
	if len(waits) == 0 {
		t.Fatal("large write was not paced")
	}

	short := shortWriter{limit: 2}
	n, err = limiter.Write(context.Background(), short, []byte("abcd"))
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write error = %v", err)
	}
	if n != 2 {
		t.Fatalf("short write count = %d", n)
	}
}

type shortWriter struct{ limit int }

func (w shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		return w.limit, nil
	}
	return len(p), nil
}

func TestRateLimiterCancellationAndConcurrentUse(t *testing.T) {
	limiter := NewRateLimiter(8)
	// Drain the initial burst, then check that cancellation is not blocked by
	// another direction sharing this connection limiter.
	if err := limiter.Wait(context.Background(), int(limiter.burst)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := limiter.Wait(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait error = %v", err)
	}

	var wg sync.WaitGroup
	fast := NewRateLimiter(80_000_000)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = fast.Wait(context.Background(), 128)
		}()
	}
	wg.Wait()
}

func TestRateLimiterWaitsForWholeDatagramAcrossBursts(t *testing.T) {
	start := time.Unix(10, 0)
	now := start
	limiter := newRateLimiter(8000, func() time.Time { return now }, func(_ context.Context, delay time.Duration) error {
		now = now.Add(delay)
		if now.Sub(start) > 3*time.Second {
			t.Fatal("waited forever for more than one bucket of credit")
		}
		return nil
	})
	if err := limiter.Wait(t.Context(), 2500); err != nil || now.Sub(start) != 1500*time.Millisecond {
		t.Fatalf("datagram wait = %v, %v", now.Sub(start), err)
	}
	if err := limiter.Wait(t.Context(), 1); err != nil || now.Sub(start) != 1501*time.Millisecond {
		t.Fatalf("subsequent byte = %v, %v", now.Sub(start), err)
	}
}
