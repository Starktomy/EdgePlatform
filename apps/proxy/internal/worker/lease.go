package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

const distributedLeaseRenewal = 30 * time.Second

var errLeaseUnavailable = errors.New("distributed proxy lease unavailable")
var errConnectionLeaseLimit = errors.New("distributed proxy connection limit reached")

// acquireLease runs through the private EdgeNode ingest socket. The proxy
// process never receives a machine certificate or a public control endpoint.
func (w *Worker) acquireLease(owner string, source netip.Addr) (func(), error) {
	// Standalone edge-proxy remains usable for local integration tests and
	// explicitly isolated deployments. Once the EdgeNode manager has created
	// the private ingest socket, every constrained admission uses the remote
	// lease path below.
	if _, err := os.Lstat(filepath.Join(w.dir, "ingest.sock")); errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	principal, err := hex.DecodeString(owner)
	if err != nil || len(principal) != 16 || !source.IsValid() || len(w.assignmentID) != 16 {
		return nil, errLeaseUnavailable
	}
	sourceDigest := sha256.Sum256(append([]byte("edge.proxy.device.v1\x00"), []byte(source.Unmap().String())...))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, conn, err := w.leaseClient(ctx)
	if err != nil {
		return nil, errLeaseUnavailable
	}
	defer conn.Close()
	lease, err := client.AcquireConnectionLease(ctx, &local.LeaseAcquireRequest{
		PrincipalId: principal, AssignmentId: append([]byte(nil), w.assignmentID[:]...), SourceDigest: sourceDigest[:],
	}, grpc.MaxCallRecvMsgSize(64<<10))
	if err != nil || len(lease.GetLeaseId()) != 16 {
		if status.Code(err) == codes.ResourceExhausted {
			return nil, errConnectionLeaseLimit
		}
		return nil, errLeaseUnavailable
	}

	leaseID := append([]byte(nil), lease.LeaseId...)
	stop := make(chan struct{})
	var once sync.Once
	go func() {
		ticker := time.NewTicker(distributedLeaseRenewal)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				call, stopCall := context.WithTimeout(context.Background(), 2*time.Second)
				client, conn, dialErr := w.leaseClient(call)
				if dialErr == nil {
					_, dialErr = client.RenewConnectionLease(call, &local.LeaseRenewRequest{LeaseId: leaseID}, grpc.MaxCallRecvMsgSize(64<<10))
					_ = conn.Close()
				}
				stopCall()
				// A failed renewal is deliberately fail-closed at the control
				// plane. The short database lease then expires even if the
				// worker is isolated and its local connection remains open.
				_ = dialErr
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(stop)
			call, stopCall := context.WithTimeout(context.Background(), 2*time.Second)
			defer stopCall()
			client, conn, dialErr := w.leaseClient(call)
			if dialErr == nil {
				_, _ = client.ReleaseConnectionLease(call, &local.LeaseReleaseRequest{LeaseId: leaseID}, grpc.MaxCallRecvMsgSize(64<<10))
				_ = conn.Close()
			}
		})
	}, nil
}

func (w *Worker) leaseClient(ctx context.Context) (local.AgentIngestClient, interface{ Close() error }, error) {
	conn, err := grpc.NewClient("passthrough:///edge-agent-ingest",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return dialAgentIngest(ctx, filepath.Join(w.dir, "ingest.sock"))
		}), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(), grpc.WithNoProxy())
	if err != nil {
		return nil, nil, err
	}
	return local.NewAgentIngestClient(conn), conn, nil
}
