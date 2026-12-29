package agent

import (
	"context"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
)

// leaseBroker keeps the current authenticated control client behind the
// private worker socket. A proxy worker can request admission without ever
// receiving the node certificate or the control endpoint list.
type leaseBroker struct {
	mu      sync.RWMutex
	client  control.MachineControlClient
	session *control.Session
	ready   chan struct{}
}

func (b *leaseBroker) bind(client control.MachineControlClient, session *control.Session) {
	b.mu.Lock()
	b.client = client
	b.session = session
	if b.ready != nil {
		close(b.ready)
		b.ready = nil
	}
	b.mu.Unlock()
}

func (b *leaseBroker) unbind(client control.MachineControlClient) {
	b.mu.Lock()
	if b.client == client {
		b.client = nil
		b.session = nil
	}
	b.mu.Unlock()
}

func (b *leaseBroker) snapshot() (control.MachineControlClient, *control.Session) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.client == nil || b.session == nil {
		return nil, nil
	}
	return b.client, &control.Session{SessionId: append([]byte(nil), b.session.SessionId...), Epoch: b.session.Epoch}
}

func (b *leaseBroker) acquire(ctx context.Context, request *local.LeaseAcquireRequest) (*control.ConnectionLease, error) {
	if request == nil || len(request.PrincipalId) != 16 || len(request.AssignmentId) != 16 || len(request.SourceDigest) != 32 || len(request.BindingDigest) != 32 {
		return nil, status.Error(codes.InvalidArgument, "invalid lease request")
	}
	// The ingest socket opens before the authenticated control stream. Wait
	// within the caller's deadline, but never replay an admission RPC after
	// an uncertain result: it may already have consumed a connection slot.
	b.mu.Lock()
	if b.client == nil && b.ready == nil {
		b.ready = make(chan struct{})
	}
	ready := b.ready
	b.mu.Unlock()
	if ready != nil {
		select {
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-ready:
		}
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, status.Error(codes.Unavailable, "control session unavailable")
	}
	return client.AcquireConnectionLease(ctx, &control.ConnectionLeaseRequest{
		Session: session, PrincipalId: append([]byte(nil), request.PrincipalId...),
		AssignmentId: append([]byte(nil), request.AssignmentId...), SourceDigest: append([]byte(nil), request.SourceDigest...),
		BindingDigest: append([]byte(nil), request.BindingDigest...),
	})
}

func (b *leaseBroker) renew(ctx context.Context, request *local.LeaseRenewRequest) (*control.ConnectionLease, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid lease renewal")
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, status.Error(codes.Unavailable, "control session unavailable")
	}
	return client.RenewConnectionLease(ctx, &control.ConnectionLeaseRenewal{Session: session, LeaseId: append([]byte(nil), request.LeaseId...)})
}

func (b *leaseBroker) release(ctx context.Context, request *local.LeaseReleaseRequest) (*control.ConnectionLeaseAck, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid lease release")
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, status.Error(codes.Unavailable, "control session unavailable")
	}
	return client.ReleaseConnectionLease(ctx, &control.ConnectionLeaseRelease{Session: session, LeaseId: append([]byte(nil), request.LeaseId...)})
}
