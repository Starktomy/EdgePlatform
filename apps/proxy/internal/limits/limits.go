// Package limits implements proxy account admission and per-connection pacing.
package limits

import (
	"context"
	"errors"
	"io"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"
)

var (
	ErrSourceDenied    = errors.New("proxy source denied")
	ErrConnectionLimit = errors.New("proxy connection limit reached")
	ErrDeviceLimit     = errors.New("proxy device limit reached")
)

// Binding is copied from a verified proxy snapshot for each admission.
type Binding struct {
	Assignment, Grant, Policy, Endpoint [16]byte
	Generation                          uint64
}

// Policy is an immutable snapshot of commercial proxy controls for one account.
// Zero limits are unlimited. RateBPS is a per-connection byte-rate limit
// expressed in bits per second.
type Policy struct {
	Binding        Binding
	MaxConnections uint32
	MaxDevices     uint32
	RateBPS        uint64
	Sources        []netip.Prefix
}

func (p Policy) Equal(other Policy) bool {
	return p.Binding == other.Binding && p.MaxConnections == other.MaxConnections && p.MaxDevices == other.MaxDevices &&
		p.RateBPS == other.RateBPS && slices.Equal(p.Sources, other.Sources)
}

func (p Policy) AllowSource(source netip.Addr) bool {
	if len(p.Sources) == 0 {
		return true
	}
	if !source.IsValid() {
		return false
	}
	source = source.Unmap()
	for _, prefix := range p.Sources {
		if prefix.Contains(source) {
			return true
		}
	}
	return false
}

// Table is the process-local connection and device reservation table. All
// mutations use one mutex; policies themselves are immutable values.
type Table struct {
	mu       sync.Mutex
	accounts map[string]*accountState
	remoteMu sync.RWMutex
	remote   LeaseAcquirer
}

// LeaseAcquirer reserves the same admission slot in the control database.
// Workers install it before serving traffic. The callback must return an
// idempotent release and close the data connection when the lease expires.
type LeaseAcquirer func(owner string, source netip.Addr, binding Binding, sharedDevice bool, expire func()) (func(), error)

type accountState struct {
	active  uint32
	sources map[string]uint32
}

func NewTable() *Table {
	return &Table{accounts: make(map[string]*accountState)}
}

func (t *Table) SetLeaseAcquirer(acquirer LeaseAcquirer) {
	if t == nil {
		return
	}
	t.remoteMu.Lock()
	t.remote = acquirer
	t.remoteMu.Unlock()
}

// Acquire reserves one connection for owner. The returned release function is
// idempotent. A device is one distinct source IP while it has an active
// connection; NATed clients therefore share one device identity.
func (t *Table) Acquire(owner string, policy Policy, source netip.Addr, expire func()) (func(), error) {
	if t == nil || policy.MaxConnections == 0 && policy.MaxDevices == 0 && len(policy.Sources) == 0 {
		return func() {}, nil
	}
	if policy.MaxConnections > 0 && owner == "" {
		return nil, ErrSourceDenied
	}
	source = source.Unmap()
	if !policy.AllowSource(source) {
		return nil, ErrSourceDenied
	}
	if policy.MaxDevices > 0 && !source.IsValid() {
		return nil, ErrDeviceLimit
	}
	sourceKey := ""
	if source.IsValid() {
		sourceKey = source.String()
	}

	t.mu.Lock()
	state := t.accounts[owner]
	if policy.MaxConnections > 0 && state != nil && state.active >= policy.MaxConnections {
		t.mu.Unlock()
		return nil, ErrConnectionLimit
	}
	if policy.MaxDevices > 0 {
		if state != nil && state.sources[sourceKey] == 0 && uint32(len(state.sources)) >= policy.MaxDevices {
			t.mu.Unlock()
			return nil, ErrDeviceLimit
		}
	}
	if state == nil {
		state = &accountState{sources: make(map[string]uint32)}
		t.accounts[owner] = state
	}
	state.active++
	if sourceKey != "" {
		state.sources[sourceKey]++
	}
	t.mu.Unlock()

	localRelease := func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		state, ok := t.accounts[owner]
		if !ok || state.active == 0 {
			return
		}
		state.active--
		if sourceKey != "" && state.sources[sourceKey] > 0 {
			state.sources[sourceKey]--
			if state.sources[sourceKey] == 0 {
				delete(state.sources, sourceKey)
			}
		}
		if state.active == 0 && len(state.sources) == 0 {
			delete(t.accounts, owner)
		}
	}
	t.remoteMu.RLock()
	acquirer := t.remote
	t.remoteMu.RUnlock()
	if acquirer == nil || policy.MaxConnections == 0 && policy.MaxDevices == 0 {
		var once sync.Once
		return func() { once.Do(localRelease) }, nil
	}
	sharedDevice := policy.MaxConnections == 0 && policy.MaxDevices > 0
	remoteRelease, err := acquirer(owner, source, policy.Binding, sharedDevice, expire)
	if err != nil {
		localRelease()
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			localRelease()
			if remoteRelease != nil {
				remoteRelease()
			}
		})
	}, nil
}

func (t *Table) Active(owner string) uint32 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if state := t.accounts[owner]; state != nil {
		return state.active
	}
	return 0
}

// RateLimiter is owned by one connection. Its mutex serializes the two copy
// directions on that connection without a process-wide map or lock.
type RateLimiter struct {
	mu             sync.Mutex
	bytesPerSecond float64
	burst          float64
	tokens         float64
	last           time.Time
	now            func() time.Time
	wait           func(context.Context, time.Duration) error
}

func NewRateLimiter(bitsPerSecond uint64) *RateLimiter {
	if bitsPerSecond == 0 {
		return nil
	}
	return newRateLimiter(bitsPerSecond, time.Now, waitContext)
}

func newRateLimiter(bitsPerSecond uint64, now func() time.Time, wait func(context.Context, time.Duration) error) *RateLimiter {
	bytesPerSecond := float64(bitsPerSecond) / 8
	burst := math.Min(math.Max(bytesPerSecond, 64), 64<<10)
	return &RateLimiter{
		bytesPerSecond: bytesPerSecond,
		burst:          burst,
		tokens:         burst,
		last:           now(),
		now:            now,
		wait:           wait,
	}
}

func waitContext(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (r *RateLimiter) ChunkSize() int {
	if r == nil {
		return 0
	}
	size := int(math.Ceil(r.bytesPerSecond / 10))
	if size < 64 {
		size = 64
	}
	if size > 32<<10 {
		size = 32 << 10
	}
	if limit := int(r.burst); size > limit {
		size = limit
	}
	if size < 1 {
		size = 1
	}
	return size
}

// Wait accounts for n bytes before they are written. It does not return until
// the token bucket has accumulated enough credit.
func (r *RateLimiter) Wait(ctx context.Context, n int) error {
	if r == nil || n <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	amount := float64(n)
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		now := r.now()
		if elapsed := now.Sub(r.last); elapsed > 0 {
			r.tokens = math.Min(r.burst, r.tokens+elapsed.Seconds()*r.bytesPerSecond)
			r.last = now
		}
		// A datagram must be sent atomically and can exceed the entire
		// bucket. Collect credit over multiple refills without splitting it.
		used := math.Min(r.tokens, amount)
		r.tokens -= used
		amount -= used
		if amount <= 0 {
			return nil
		}
		deficit := math.Min(amount, r.burst)
		delay := time.Duration(math.Ceil(deficit / r.bytesPerSecond * float64(time.Second)))
		if delay < time.Nanosecond {
			delay = time.Nanosecond
		}
		if err := r.wait(ctx, delay); err != nil {
			r.tokens = math.Min(r.burst, r.tokens+float64(n)-amount)
			return err
		}
	}
}

// Refund returns credit for bytes reserved before an incomplete write.
func (r *RateLimiter) Refund(n int) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	if r.tokens+float64(n) > r.burst {
		r.tokens = r.burst
	} else {
		r.tokens += float64(n)
	}
	r.mu.Unlock()
}

// Write paces p through a single connection limiter and preserves io.Writer's
// partial-write contract.
func (r *RateLimiter) Write(ctx context.Context, dst io.Writer, p []byte) (int, error) {
	if r == nil {
		return dst.Write(p)
	}
	total := 0
	chunkSize := r.ChunkSize()
	for len(p) > 0 {
		chunk := p
		if len(chunk) > chunkSize {
			chunk = chunk[:chunkSize]
		}
		if err := r.Wait(ctx, len(chunk)); err != nil {
			return total, err
		}
		n, err := dst.Write(chunk)
		total += n
		if n < len(chunk) {
			r.Refund(len(chunk) - n)
			if err == nil {
				err = io.ErrShortWrite
			}
			return total, err
		}
		if err != nil {
			return total, err
		}
		p = p[len(chunk):]
	}
	return total, nil
}
