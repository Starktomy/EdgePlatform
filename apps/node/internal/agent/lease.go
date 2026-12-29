package agent

import (
	"context"
	"errors"
	"sync"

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
}

func (b *leaseBroker) bind(client control.MachineControlClient, session *control.Session) {
	b.mu.Lock()
	b.client = client
	b.session = session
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
	if request == nil || len(request.PrincipalId) != 16 || len(request.AssignmentId) != 16 || len(request.SourceDigest) != 32 {
		return nil, errors.New("invalid lease request")
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, errDisconnected
	}
	return client.AcquireConnectionLease(ctx, &control.ConnectionLeaseRequest{
		Session: session, PrincipalId: append([]byte(nil), request.PrincipalId...),
		AssignmentId: append([]byte(nil), request.AssignmentId...), SourceDigest: append([]byte(nil), request.SourceDigest...),
	})
}

func (b *leaseBroker) renew(ctx context.Context, request *local.LeaseRenewRequest) (*control.ConnectionLease, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, errors.New("invalid lease renewal")
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, errDisconnected
	}
	return client.RenewConnectionLease(ctx, &control.ConnectionLeaseRenewal{Session: session, LeaseId: append([]byte(nil), request.LeaseId...)})
}

func (b *leaseBroker) release(ctx context.Context, request *local.LeaseReleaseRequest) (*control.ConnectionLeaseAck, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, errors.New("invalid lease release")
	}
	client, session := b.snapshot()
	if client == nil {
		return nil, errDisconnected
	}
	return client.ReleaseConnectionLease(ctx, &control.ConnectionLeaseRelease{Session: session, LeaseId: append([]byte(nil), request.LeaseId...)})
}
