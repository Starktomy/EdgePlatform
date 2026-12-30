package worker

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/status"
)

type leaseTestServer struct {
	local.UnimplementedAgentIngestServer
	digest    [32]byte
	ttl       time.Duration
	renewCode codes.Code
	acquired  atomic.Int32
	renewed   atomic.Int32
	released  chan struct{}
}

func (s *leaseTestServer) AcquireConnectionLease(_ context.Context, r *local.LeaseAcquireRequest) (*control.ConnectionLease, error) {
	if !bytes.Equal(r.BindingDigest, s.digest[:]) || len(r.SourceDigest) != 32 {
		return nil, status.Error(codes.PermissionDenied, "unrecognized test binding")
	}
	s.acquired.Add(1)
	return &control.ConnectionLease{LeaseId: id(), ExpiresAtUnixMs: time.Now().Add(s.ttl).UnixMilli(), ValidForMs: s.ttl.Milliseconds()}, nil
}
func (s *leaseTestServer) RenewConnectionLease(ctx context.Context, r *local.LeaseRenewRequest) (*control.ConnectionLease, error) {
	s.renewed.Add(1)
	if s.renewCode == codes.DeadlineExceeded {
		<-ctx.Done()
	}
	if s.renewCode != codes.OK {
		return nil, status.Error(s.renewCode, "renewal failed")
	}
	return &control.ConnectionLease{LeaseId: r.LeaseId, ExpiresAtUnixMs: time.Now().Add(s.ttl).UnixMilli(), ValidForMs: s.ttl.Milliseconds()}, nil
}
func (s *leaseTestServer) ReleaseConnectionLease(context.Context, *local.LeaseReleaseRequest) (*control.ConnectionLeaseAck, error) {
	select {
	case s.released <- struct{}{}:
	default:
	}
	return &control.ConnectionLeaseAck{Released: true}, nil
}

func startLeaseTestServer(t *testing.T, f *fixture, bundle *access.AccessBundle, endpoint []byte, code codes.Code) *leaseTestServer {
	t.Helper()
	b := bundle.Upsert[0]
	s := &leaseTestServer{ttl: 600 * time.Millisecond, renewCode: code, released: make(chan struct{}, 1),
		digest: policy.LeaseBinding([16]byte(f.machine), [16]byte(b.PrincipalId), [16]byte(endpoint), [16]byte(bundle.Grants[0].Id), [16]byte(b.AccessPolicyId), b.Generation)}
	path := filepath.Join(f.dir, "ingest.sock")
	listener, err := net.Listen("unix", path)
	must(t, err)
	must(t, os.Chmod(path, 0600))
	server := grpc.NewServer()
	local.RegisterAgentIngestServer(server, s)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	return s
}

func TestAdmissionWaitsForRestartingController(t *testing.T) {
	f := newFixture(t, "127.0.0.1:8080")
	plan := f.plan(1, 1, hash(t, "lease"))
	plan.Access.Upsert[0].AccessPolicyId = id()
	client, err := newLeaseClient(f.dir)
	must(t, err)
	defer client.Close()
	binding := limits.Binding{
		Assignment: [16]byte(f.machine), Endpoint: [16]byte(f.ep1), Generation: 1,
		Grant: [16]byte(plan.Access.Grants[0].Id), Policy: [16]byte(plan.Access.Upsert[0].AccessPolicyId),
	}
	result := make(chan error, 1)
	go func() {
		release, err := client.acquire(hex.EncodeToString(f.principal), netip.IPv4Unspecified(), binding, false, func() {})
		if err == nil {
			release()
		}
		result <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for state := client.conn.GetState(); state != connectivity.TransientFailure; state = client.conn.GetState() {
		if !client.conn.WaitForStateChange(ctx, state) {
			t.Fatal("expected the initial dial to encounter the missing controller socket")
		}
	}
	startLeaseTestServer(t, f, plan.Access, f.ep1, codes.OK)
	must(t, <-result)
}

func TestForwardDistributedLeaseLifecycle(t *testing.T) {
	target, stop := sbEcho(t)
	defer stop()
	for _, test := range []struct {
		name           string
		code           codes.Code
		missing, socks bool
	}{
		{"missing", codes.OK, true, false},
		{"unavailable", codes.Unavailable, false, false},
		{"renewal hangs", codes.DeadlineExceeded, false, true},
		{"revoked", codes.PermissionDenied, false, false},
		{"renewed", codes.OK, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t, target)
			plan := f.plan(1, 1, hash(t, "lease"))
			b := plan.Access.Upsert[0]
			b.AccessPolicyId = id()
			b.AccessPolicy = &access.AccessPolicy{MaxConnections: 1, MaxDevices: 1}
			endpoint := f.ep1
			if test.socks {
				endpoint = f.ep2
			}
			var s *leaseTestServer
			if !test.missing {
				s = startLeaseTestServer(t, f, plan.Access, endpoint, test.code)
			}
			w := f.open()
			result, err := w.Execute(t.Context(), f.request(plan))
			must(t, err)
			if result.State != control.ResultState_VERIFIED {
				t.Fatal("snapshot rejected")
			}
			if test.missing {
				f.requestHTTP("CONNECT", target, "lease", http.StatusTooManyRequests).Close()
				waitActive(t, w, hex.EncodeToString(f.principal), 0)
				return
			}
			var c net.Conn
			if test.socks {
				c = f.socksTunnel("lease", netip.MustParseAddrPort(target), 0)
			} else {
				c = f.requestHTTP("CONNECT", target, "lease", http.StatusOK)
			}
			must(t, sbEchoRoundTrip(c, "hello"))
			if test.code == codes.OK {
				time.Sleep(2 * s.ttl)
				must(t, sbEchoRoundTrip(c, "still live"))
				c.Close()
			} else {
				wait := 2 * time.Second
				if test.code == codes.PermissionDenied {
					wait = 500 * time.Millisecond
				}
				closed(t, c, wait)
			}
			waitActive(t, w, hex.EncodeToString(f.principal), 0)
			if s.renewed.Load() == 0 {
				t.Fatal("renewal was never attempted")
			}
			select {
			case <-s.released:
			case <-time.After(2 * time.Second):
				t.Fatal("missing release")
			}
		})
	}
}

func TestVLESSDistributedLeaseRevocation(t *testing.T) {
	target, stopEcho := sbEcho(t)
	defer stopEcho()
	f := newFixture(t, target)
	serverPort, socksPort := sbFreePort(t), sbFreePort(t)
	uuid := "11111111-1111-4111-8111-111111111111"
	plan := sbPlan(f, 1, 1, serverPort, uuid)
	b := plan.Access.Upsert[0]
	b.AccessPolicyId = id()
	b.AccessPolicy = &access.AccessPolicy{MaxDevices: 1}
	s := startLeaseTestServer(t, f, plan.Access, f.ep1, codes.PermissionDenied)
	w := f.open()
	result, err := w.Execute(t.Context(), f.request(plan))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatal("snapshot rejected")
	}
	_, stopClient := sbClient(t, socksPort, serverPort, uuid)
	defer stopClient()
	c, err := sbSocksDial(socksPort, mustPort(t, target))
	must(t, err)
	defer c.Close()
	must(t, sbEchoRoundTrip(c, "vless-lease"))
	closed(t, c, 2*time.Second)
	waitActive(t, w, hex.EncodeToString(f.principal), 0)
	if s.renewed.Load() != 1 {
		t.Fatal("renewal rejection did not terminate the connection")
	}
}

func TestDeviceOnlyLeaseSharedAcrossConnections(t *testing.T) {
	f := newFixture(t, "127.0.0.1:8080")
	plan := f.plan(1, 1, hash(t, "lease"))
	b := plan.Access.Upsert[0]
	b.AccessPolicyId = id()
	s := startLeaseTestServer(t, f, plan.Access, f.ep1, codes.PermissionDenied)
	client, err := newLeaseClient(f.dir)
	must(t, err)
	defer client.Close()

	binding := limits.Binding{
		Assignment: [16]byte(f.machine), Endpoint: [16]byte(f.ep1), Generation: 1,
		Grant: [16]byte(plan.Access.Grants[0].Id), Policy: [16]byte(b.AccessPolicyId),
	}
	source := netip.MustParseAddr("192.0.2.55")
	owner := hex.EncodeToString(f.principal)
	var expired atomic.Int32
	releases := make([]func(), 0, 10)
	for range 10 {
		rel, err := client.acquire(owner, source, binding, true, func() { expired.Add(1) })
		must(t, err)
		releases = append(releases, rel)
	}
	if s.acquired.Load() != 1 {
		t.Fatalf("expected 1 shared AcquireConnectionLease RPC, got %d", s.acquired.Load())
	}
	deadline := time.Now().Add(2 * time.Second)
	for expired.Load() < 10 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if expired.Load() != 10 {
		t.Fatalf("expected all 10 attached connections to expire, got %d", expired.Load())
	}
	if s.renewed.Load() != 1 {
		t.Fatalf("expected 1 shared RenewConnectionLease RPC, got %d", s.renewed.Load())
	}
	for _, rel := range releases {
		rel()
	}
}
