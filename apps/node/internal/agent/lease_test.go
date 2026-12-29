package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type leaseControlClient struct {
	control.MachineControlClient
	seen chan *control.ConnectionLeaseRequest
}

func (c *leaseControlClient) AcquireConnectionLease(_ context.Context, r *control.ConnectionLeaseRequest, _ ...grpc.CallOption) (*control.ConnectionLease, error) {
	c.seen <- r
	return &control.ConnectionLease{LeaseId: random(16), ValidForMs: 90000}, nil
}

func TestLeaseBrokerOnlyForProxySocket(t *testing.T) {
	var broker leaseBroker
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	socket := func(b *leaseBroker) local.AgentIngestClient {
		dir, err := os.MkdirTemp("", "edge-ingest-")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		child, stop := context.WithCancel(ctx)
		go func() { done <- serveUsageIngest(child, dir, nil, nil, b) }()
		t.Cleanup(func() {
			stop()
			if err := <-done; err != nil {
				t.Error(err)
			}
			os.RemoveAll(dir)
		})
		conn, err := grpc.NewClient("unix://"+filepath.Join(dir, "ingest.sock"), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return local.NewAgentIngestClient(conn)
	}
	proxy, cdn := socket(&broker), socket(nil)
	request := &local.LeaseAcquireRequest{AssignmentId: random(16), PrincipalId: random(16), BindingDigest: random(32), SourceDigest: random(32)}
	client := &leaseControlClient{seen: make(chan *control.ConnectionLeaseRequest, 2)}
	session := &control.Session{SessionId: random(16), Epoch: 11}
	broker.bind(client, session)
	if _, err := cdn.AcquireConnectionLease(ctx, request, grpc.WaitForReady(true)); err == nil {
		t.Fatal("CDN worker obtained a lease")
	}
	reply, err := proxy.AcquireConnectionLease(ctx, request, grpc.WaitForReady(true))
	if err != nil || reply.GetValidForMs() != 90000 {
		t.Fatalf("acquire: %v", err)
	}
	got := <-client.seen
	if !proto.Equal(got.Session, session) || !bytes.Equal(got.BindingDigest, request.BindingDigest) || !bytes.Equal(got.SourceDigest, request.SourceDigest) {
		t.Fatal("lease broker lost session or binding")
	}
	broker.unbind(client)
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if _, err = proxy.AcquireConnectionLease(short, request); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("disconnected lease request: %v", err)
	}
	next := &control.Session{SessionId: random(16), Epoch: 12}
	timer := time.AfterFunc(100*time.Millisecond, func() { broker.bind(client, next) })
	defer timer.Stop()
	if _, err = proxy.AcquireConnectionLease(ctx, request); err != nil {
		t.Fatalf("admission across reconnect: %v", err)
	}
	if !proto.Equal((<-client.seen).Session, next) || len(client.seen) != 0 {
		t.Fatal("expected one admission on the new control session")
	}
}
