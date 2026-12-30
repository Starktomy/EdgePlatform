package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

var errLeaseUnavailable = errors.New("distributed proxy lease unavailable")

type sharedLeaseKey struct {
	owner   string
	source  netip.Addr
	binding limits.Binding
}

type managedLease struct {
	id        [16]byte
	sharedKey *sharedLeaseKey
	deadline  time.Time
	nextRenew time.Time
	retry     bool
	renewing  bool
	refs      int
	expires   map[uint64]func()
	closed    bool
	released  bool
}

type leaseClient struct {
	conn      *grpc.ClientConn
	rpc       local.AgentIngestClient
	releasing chan struct{}
	sem       chan struct{}
	wake      chan struct{}
	done      chan struct{}
	stopOnce  sync.Once

	mu     sync.Mutex
	nextID uint64
	leases map[[16]byte]*managedLease
	shared map[sharedLeaseKey]*managedLease
}

func newLeaseClient(dir string) (*leaseClient, error) {
	path := filepath.Join(dir, "ingest.sock")
	conn, err := grpc.NewClient("passthrough:///edge-agent-ingest",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return dialAgentIngest(ctx, path) }),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 50 * time.Millisecond, Multiplier: 1.5, Jitter: 0.2, MaxDelay: 250 * time.Millisecond},
			MinConnectTimeout: time.Second,
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(), grpc.WithNoProxy(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(64<<10)))
	if err != nil {
		return nil, err
	}
	c := &leaseClient{
		conn:      conn,
		rpc:       local.NewAgentIngestClient(conn),
		releasing: make(chan struct{}, 512),
		sem:       make(chan struct{}, 8),
		wake:      make(chan struct{}, 1),
		done:      make(chan struct{}),
		leases:    make(map[[16]byte]*managedLease),
		shared:    make(map[sharedLeaseKey]*managedLease),
	}
	go c.run()
	return c, nil
}

func (l *leaseClient) Close() {
	l.stopOnce.Do(func() {
		close(l.done)
		_ = l.conn.Close()
	})
}

func (l *leaseClient) signalWake() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// Anchor the database's remaining TTL to the monotonic time before the RPC.
// Network delay can shorten the local reservation but cannot extend it.
func leaseDeadline(start time.Time, lease *control.ConnectionLease) (time.Time, bool) {
	if len(lease.GetLeaseId()) != 16 || lease.GetValidForMs() <= 0 || lease.ValidForMs > 90000 || lease.ExpiresAtUnixMs <= 0 {
		return time.Time{}, false
	}
	deadline := start.Add(time.Duration(lease.ValidForMs) * time.Millisecond)
	return deadline, time.Now().Before(deadline)
}

func renewDelay(deadline time.Time, retry bool) time.Duration {
	left := time.Until(deadline)
	if left <= 0 {
		return 0
	}
	delay := min(30*time.Second, max(100*time.Millisecond, left/3))
	if retry {
		delay = min(delay, 2*time.Second)
	}
	return min(left, delay)
}

func (l *leaseClient) attachRelease(entry *managedLease, cbID uint64) func() {
	return sync.OnceFunc(func() {
		l.mu.Lock()
		delete(entry.expires, cbID)
		entry.refs--
		shouldRelease := entry.refs <= 0 && !entry.released
		if shouldRelease {
			entry.released = true
			entry.closed = true
			delete(l.leases, entry.id)
			if entry.sharedKey != nil && l.shared[*entry.sharedKey] == entry {
				delete(l.shared, *entry.sharedKey)
			}
		}
		l.mu.Unlock()
		if shouldRelease {
			l.signalWake()
			l.asyncRelease(entry.id)
		}
	})
}

func (l *leaseClient) asyncRelease(id [16]byte) {
	// The data path must never block on a release. Excess or lost requests
	// consume their existing slot only until its original expiry.
	select {
	case l.releasing <- struct{}{}:
		go func() {
			defer func() { <-l.releasing }()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, _ = l.rpc.ReleaseConnectionLease(ctx, &local.LeaseReleaseRequest{LeaseId: id[:]})
		}()
	default:
	}
}

func (l *leaseClient) acquire(owner string, source netip.Addr, b limits.Binding, sharedDevice bool, expire func()) (func(), error) {
	principal, err := hex.DecodeString(owner)
	if err != nil || len(principal) != 16 || !source.IsValid() || expire == nil || b.Generation == 0 || b.Endpoint == [16]byte{} {
		return nil, errLeaseUnavailable
	}
	var sk sharedLeaseKey
	if sharedDevice {
		sk = sharedLeaseKey{owner: owner, source: source.Unmap(), binding: b}
		l.mu.Lock()
		if entry := l.shared[sk]; entry != nil && !entry.closed && time.Now().Before(entry.deadline) {
			l.nextID++
			cbID := l.nextID
			entry.refs++
			entry.expires[cbID] = expire
			l.mu.Unlock()
			return l.attachRelease(entry, cbID), nil
		}
		l.mu.Unlock()
	}

	binding := policy.LeaseBinding(b.Assignment, [16]byte(principal), b.Endpoint, b.Grant, b.Policy, b.Generation)
	sourceDigest := sha256.Sum256([]byte("edge.proxy.device.v1\x00" + source.Unmap().String()))
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lease, err := l.rpc.AcquireConnectionLease(ctx, &local.LeaseAcquireRequest{
		PrincipalId: principal, AssignmentId: b.Assignment[:], SourceDigest: sourceDigest[:], BindingDigest: binding[:],
	}, grpc.WaitForReady(true))
	if status.Code(err) == codes.ResourceExhausted {
		return nil, limits.ErrConnectionLimit
	}
	deadline, ok := leaseDeadline(start, lease)
	if err != nil || !ok {
		return nil, errLeaseUnavailable
	}
	var id [16]byte
	copy(id[:], lease.LeaseId)

	l.mu.Lock()
	select {
	case <-l.done:
		l.mu.Unlock()
		l.asyncRelease(id)
		return nil, errLeaseUnavailable
	default:
	}
	if sharedDevice {
		if existing := l.shared[sk]; existing != nil && !existing.closed && time.Now().Before(existing.deadline) {
			l.nextID++
			cbID := l.nextID
			existing.refs++
			existing.expires[cbID] = expire
			l.mu.Unlock()
			l.asyncRelease(id)
			return l.attachRelease(existing, cbID), nil
		}
	}
	l.nextID++
	cbID := l.nextID
	entry := &managedLease{
		id:        id,
		deadline:  deadline,
		nextRenew: time.Now().Add(renewDelay(deadline, false)),
		refs:      1,
		expires:   map[uint64]func(){cbID: expire},
	}
	if sharedDevice {
		skCopy := sk
		entry.sharedKey = &skCopy
		l.shared[sk] = entry
	}
	l.leases[id] = entry
	l.mu.Unlock()
	l.signalWake()

	return l.attachRelease(entry, cbID), nil
}

func (l *leaseClient) run() {
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		now := time.Now()
		var expired []func()
		var toRenew []*managedLease
		var nextWake time.Time

		l.mu.Lock()
		for id, entry := range l.leases {
			if entry.closed {
				delete(l.leases, id)
				continue
			}
			if !now.Before(entry.deadline) {
				entry.closed = true
				delete(l.leases, id)
				if entry.sharedKey != nil && l.shared[*entry.sharedKey] == entry {
					delete(l.shared, *entry.sharedKey)
				}
				for _, fn := range entry.expires {
					expired = append(expired, fn)
				}
				entry.expires = nil
				continue
			}
			target := entry.deadline
			if !entry.renewing {
				if !now.Before(entry.nextRenew) {
					select {
					case l.sem <- struct{}{}:
						entry.renewing = true
						toRenew = append(toRenew, entry)
					default:
						entry.nextRenew = now.Add(50 * time.Millisecond)
						target = minTime(target, entry.nextRenew)
					}
				} else {
					target = minTime(target, entry.nextRenew)
				}
			}
			if nextWake.IsZero() || target.Before(nextWake) {
				nextWake = target
			}
		}
		l.mu.Unlock()

		for _, fn := range expired {
			fn()
		}
		for _, entry := range toRenew {
			go l.renewOne(entry)
		}

		var wait time.Duration
		if nextWake.IsZero() {
			wait = time.Hour
		} else {
			wait = max(time.Millisecond, time.Until(nextWake))
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)

		select {
		case <-l.done:
			return
		case <-l.wake:
		case <-timer.C:
		}
	}
}

func (l *leaseClient) renewOne(entry *managedLease) {
	defer func() {
		<-l.sem
		l.signalWake()
	}()

	l.mu.Lock()
	if entry.closed {
		entry.renewing = false
		l.mu.Unlock()
		return
	}
	id := entry.id
	deadline := entry.deadline
	l.mu.Unlock()

	start := time.Now()
	if !start.Before(deadline) {
		l.expireEntry(entry)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), minTime(deadline, start.Add(2*time.Second)))
	lease, err := l.rpc.RenewConnectionLease(ctx, &local.LeaseRenewRequest{LeaseId: id[:]})
	cancel()

	select {
	case <-l.done:
		return
	default:
	}
	if !time.Now().Before(deadline) {
		l.expireEntry(entry)
		return
	}
	if err != nil {
		switch status.Code(err) {
		case codes.Unavailable, codes.DeadlineExceeded, codes.Unknown, codes.Canceled, codes.Internal:
			l.mu.Lock()
			if !entry.closed {
				entry.renewing = false
				entry.retry = true
				entry.nextRenew = time.Now().Add(renewDelay(deadline, true))
			}
			l.mu.Unlock()
			return
		default:
			l.expireEntry(entry)
			return
		}
	}
	next, ok := leaseDeadline(start, lease)
	if !ok || !bytes.Equal(id[:], lease.LeaseId) {
		l.expireEntry(entry)
		return
	}
	l.mu.Lock()
	if !entry.closed {
		entry.deadline = next
		entry.retry = false
		entry.renewing = false
		entry.nextRenew = time.Now().Add(renewDelay(next, false))
	}
	l.mu.Unlock()
}

func (l *leaseClient) expireEntry(entry *managedLease) {
	var expired []func()
	l.mu.Lock()
	if !entry.closed {
		entry.closed = true
		entry.renewing = false
		delete(l.leases, entry.id)
		if entry.sharedKey != nil && l.shared[*entry.sharedKey] == entry {
			delete(l.shared, *entry.sharedKey)
		}
		for _, fn := range entry.expires {
			expired = append(expired, fn)
		}
		entry.expires = nil
	}
	l.mu.Unlock()
	for _, fn := range expired {
		fn()
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
