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

type leaseClient struct {
	conn      *grpc.ClientConn
	rpc       local.AgentIngestClient
	releasing chan struct{}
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
	return &leaseClient{conn: conn, rpc: local.NewAgentIngestClient(conn), releasing: make(chan struct{}, 512)}, nil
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

func (l *leaseClient) acquire(owner string, source netip.Addr, b limits.Binding, expire func()) (func(), error) {
	principal, err := hex.DecodeString(owner)
	if err != nil || len(principal) != 16 || !source.IsValid() || expire == nil || b.Generation == 0 || b.Endpoint == [16]byte{} {
		return nil, errLeaseUnavailable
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
	id := bytes.Clone(lease.LeaseId)
	watch, stop := context.WithCancel(context.Background())
	go l.maintain(watch, id, deadline, expire)
	return sync.OnceFunc(func() {
		stop()
		// The data path must never block on a release. Excess or lost requests
		// consume their existing slot only until its original expiry.
		select {
		case l.releasing <- struct{}{}:
			go func() {
				defer func() { <-l.releasing }()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = l.rpc.ReleaseConnectionLease(ctx, &local.LeaseReleaseRequest{LeaseId: id})
			}()
		default:
		}
	}), nil
}

func (l *leaseClient) maintain(ctx context.Context, id []byte, deadline time.Time, expire func()) {
	var retry bool
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			expire()
			return
		}
		// Do not spin when the published grant itself is about to expire.
		delay := min(30*time.Second, max(100*time.Millisecond, left/3))
		if retry {
			delay = min(delay, 2*time.Second)
		}
		timer := time.NewTimer(min(left, delay))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		start := time.Now()
		if !start.Before(deadline) {
			expire()
			return
		}
		call, cancel := context.WithDeadline(ctx, earlierDeadline(deadline, start.Add(2*time.Second)))
		lease, err := l.rpc.RenewConnectionLease(call, &local.LeaseRenewRequest{LeaseId: id})
		cancel()
		if ctx.Err() != nil {
			return
		}
		if !time.Now().Before(deadline) {
			expire()
			return
		}
		if err != nil {
			switch status.Code(err) {
			case codes.Unavailable, codes.DeadlineExceeded, codes.Unknown, codes.Canceled, codes.Internal:
				retry = true
				continue
			default:
				expire()
				return
			}
		}
		next, ok := leaseDeadline(start, lease)
		if !ok || !bytes.Equal(id, lease.LeaseId) {
			expire()
			return
		}
		deadline = next
		retry = false
	}
}

func earlierDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
