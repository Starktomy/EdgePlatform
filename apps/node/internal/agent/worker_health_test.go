package agent

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type healthWorkload struct {
	local.UnimplementedWorkloadServer
	module       pb.Module
	buildID      string
	features     []string
	schemas      []uint32
	describeErr  error
	statusErr    error
	status       *pb.Health
	lastRequest  *local.StatusRequest
	describeWait time.Duration
}

func (w *healthWorkload) Describe(ctx context.Context, _ *local.DescribeRequest) (*local.Capabilities, error) {
	if w.describeWait > 0 {
		select {
		case <-time.After(w.describeWait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if w.describeErr != nil {
		return nil, w.describeErr
	}
	return &local.Capabilities{Module: w.module, BuildId: w.buildID, Features: append([]string(nil), w.features...), SchemaVersions: w.schemas}, nil
}

func (w *healthWorkload) Status(_ context.Context, req *local.StatusRequest) (*local.StatusResponse, error) {
	w.lastRequest = req
	if w.statusErr != nil {
		return nil, w.statusErr
	}
	return &local.StatusResponse{Health: w.status}, nil
}

func startHealthWorker(t *testing.T, dir string, workload *healthWorkload) func() {
	t.Helper()
	if err := prepareWorker(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "worker.sock")
	_ = os.Remove(path)
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	server := grpc.NewServer()
	local.RegisterWorkloadServer(server, workload)
	go func() { _ = server.Serve(listener) }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		server.Stop()
		_ = listener.Close()
		_ = os.Remove(path)
	}
	t.Cleanup(stop)
	return stop
}

func activeTarget(module pb.Module) *pb.Target {
	id := random(16)
	return &pb.Target{Module: module, ResourceId: id, AssignmentId: id}
}

func activeVersion(module pb.Module) *pb.Version {
	return &pb.Version{Target: activeTarget(module), Revision: 3, ContentSha256: random(32)}
}

func TestProbeWorkerHealth(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	active := activeVersion(pb.Module_CDN)
	workload := &healthWorkload{
		module: pb.Module_CDN, buildID: "edge-cdn-test", features: []string{"cdn_https_v1", "http2"},
		status: &pb.Health{Active: active, Ready: true},
	}
	stop := startHealthWorker(t, dir, workload)
	store := &store{}
	healthy := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir)
	if healthy == nil || healthy.Module != pb.Module_CDN || !healthy.Reachable || !healthy.Ready ||
		healthy.BuildId != "edge-cdn-test" || len(healthy.Features) != 2 || healthy.Features[0] != "cdn_https_v1" ||
		healthy.Features[1] != "http2" || !sameVersion(healthy.Active, active) || healthy.ReasonCode != "" {
		t.Fatalf("healthy probe = %+v", healthy)
	}
	if workload.lastRequest == nil || workload.lastRequest.Target != nil {
		t.Fatalf("status request without target: %+v", workload.lastRequest)
	}

	store.rememberWorkerTarget(active.Target)
	_ = store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir)
	if workload.lastRequest == nil || workload.lastRequest.Target == nil || !sameVersion(&pb.Version{Target: workload.lastRequest.Target}, &pb.Version{Target: active.Target}) {
		t.Fatalf("status target = %+v", workload.lastRequest)
	}

	workload.status = &pb.Health{Ready: false, ReasonCode: "not_serving"}
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); probe.Ready || !probe.Reachable || probe.ReasonCode != "not_serving" {
		t.Fatalf("degraded probe = %+v", probe)
	}
	workload.status = &pb.Health{Ready: true}
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); probe.Ready || !probe.Reachable || probe.ReasonCode != "invalid_status" {
		t.Fatalf("invalid ready probe = %+v", probe)
	}
	workload.describeErr = status.Error(codes.Unavailable, "closed")
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); probe.Reachable || probe.Ready || probe.ReasonCode != "worker_unavailable" {
		t.Fatalf("unavailable probe = %+v", probe)
	}
	workload.describeErr = nil
	workload.module = pb.Module_PROXY
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); !probe.Reachable || probe.Ready || probe.ReasonCode != "module_mismatch" {
		t.Fatalf("mismatch probe = %+v", probe)
	}
	workload.module = pb.Module_CDN
	workload.statusErr = status.Error(codes.NotFound, "unknown target")
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); !probe.Reachable || probe.Ready || probe.ReasonCode != "target_unknown" {
		t.Fatalf("unknown target probe = %+v", probe)
	}
	stop()
	if probe := store.probeWorkerHealth(context.Background(), pb.Module_CDN, dir); probe.Reachable || probe.Ready || probe.ReasonCode != "worker_unavailable" {
		t.Fatalf("stopped worker probe = %+v", probe)
	}
}

func TestWorkerHealthBackgroundAndRecovery(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	workload := &healthWorkload{
		module: pb.Module_PROXY, buildID: "forward-test", features: []string{"http", "socks5", "unknown"},
		status: &pb.Health{Active: activeVersion(pb.Module_PROXY), Ready: true},
	}
	stop := startHealthWorker(t, dir, workload)
	store := &store{proxyDir: dir}
	first := store.workerHealth(context.Background())
	if len(first) != 1 || first[0].Module != pb.Module_PROXY || !first[0].Reachable || !first[0].Ready ||
		len(first[0].Features) != 2 {
		t.Fatalf("initial health = %+v", first)
	}
	stop()
	stopped := store.workerHealth(context.Background())
	if len(stopped) != 1 || stopped[0].Reachable || stopped[0].Ready || stopped[0].ReasonCode != "worker_unavailable" {
		t.Fatalf("stopped health = %+v", stopped)
	}
	workload.statusErr = nil
	workload.describeErr = nil
	workload.status = &pb.Health{Active: activeVersion(pb.Module_PROXY), Ready: true}
	startHealthWorker(t, dir, workload)
	recovered := store.workerHealth(context.Background())
	if len(recovered) != 1 || !recovered[0].Reachable || !recovered[0].Ready {
		t.Fatalf("recovered health = %+v", recovered)
	}
}

func TestWorkerProbeTimeoutAndUnsafeSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	workload := &healthWorkload{module: pb.Module_CDN, buildID: "slow", describeWait: time.Second}
	startHealthWorker(t, dir, workload)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if probe := (&store{}).probeWorkerHealth(ctx, pb.Module_CDN, dir); probe.Reachable || probe.Ready || probe.ReasonCode != "probe_timeout" {
		t.Fatalf("timeout probe = %+v", probe)
	}
	if err := os.Chmod(filepath.Join(dir, "worker.sock"), 0644); err != nil {
		t.Fatal(err)
	}
	if probe := (&store{}).probeWorkerHealth(context.Background(), pb.Module_CDN, dir); probe.Reachable || probe.ReasonCode != "worker_unavailable" {
		t.Fatalf("unsafe socket probe = %+v", probe)
	}
}

func sameVersion(a, b *pb.Version) bool {
	if a == nil || b == nil || a.Target == nil || b.Target == nil {
		return a == b
	}
	return a.Revision == b.Revision && a.Target.Module == b.Target.Module &&
		string(a.Target.ResourceId) == string(b.Target.ResourceId) &&
		string(a.Target.AssignmentId) == string(b.Target.AssignmentId) &&
		string(a.ContentSha256) == string(b.ContentSha256)
}

func TestRouterProbePreservesCachedObservationAge(t *testing.T) {
	for _, age := range []time.Duration{5 * time.Second, time.Minute} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		sampled := time.Now().Add(-age).UnixMilli()
		stop := startHealthWorker(t, dir, &healthWorkload{module: pb.Module_ROUTING, buildID: "edge-router-test",
			features: []string{"bird"},
			status:   &pb.Health{Active: activeVersion(pb.Module_ROUTING), Ready: true, LastProbeUnixMs: sampled}})
		h := (&store{}).probeWorkerHealth(t.Context(), pb.Module_ROUTING, dir)
		stop()
		if age == time.Minute {
			if h.Ready || h.ReasonCode != "stale_routing_sample" || h.Active == nil || len(h.Features) == 0 {
				t.Fatalf("stale observation lost features/active or was ready: %v", h)
			}
		} else if !h.Ready || h.LastProbeUnixMs != sampled {
			t.Fatalf("lost time of observation: %v", h)
		}
	}
}

func TestRouterProbeToleratesSmallForwardSkewAndPreservesMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	active := activeVersion(pb.Module_ROUTING)
	sampled := time.Now().Add(2 * time.Second).UnixMilli()
	stop := startHealthWorker(t, dir, &healthWorkload{
		module: pb.Module_ROUTING, buildID: "edge-router-test", features: []string{"bird", "kernel_fib"},
		status: &pb.Health{Active: active, Ready: true, LastProbeUnixMs: sampled},
	})
	h := (&store{}).probeWorkerHealth(t.Context(), pb.Module_ROUTING, dir)
	stop()
	if !h.Ready || h.ReasonCode != "" || h.LastProbeUnixMs != sampled {
		t.Fatalf("expected small NTP skew tolerance, got %+v", h)
	}
}

func TestHasWorkerOutboxRoom(t *testing.T) {
	s := &store{Proxy: &workerState{Outbox: make([][]byte, maxWorkerReceipts)}}
	if s.hasWorkerOutboxRoom(pb.Module_PROXY) {
		t.Fatal("expected full proxy outbox")
	}
	if !s.hasWorkerOutboxRoom(pb.Module_CDN) {
		t.Fatal("expected empty cdn outbox to have room")
	}
	s.Proxy.Outbox = s.Proxy.Outbox[:maxWorkerReceipts-1]
	if !s.hasWorkerOutboxRoom(pb.Module_PROXY) {
		t.Fatal("expected room after ack")
	}
}

func TestProxyExtensionNegotiation(t *testing.T) {
	for _, version := range []uint32{1, policy.SingBox114Schema} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		stub := &healthWorkload{module: pb.Module_PROXY, buildID: "edge-proxy-test", features: []string{"singbox_v1", policy.SingBox114Capability}, schemas: []uint32{version}}
		startHealthWorker(t, dir, stub)
		got := (&store{}).probeWorker(t.Context(), pb.Module_PROXY, dir, false)
		if !got.Reachable || !slices.Contains(got.Features, "singbox_v1") ||
			slices.Contains(got.Features, policy.SingBox114Capability) != (version == policy.SingBox114Schema) || stub.lastRequest != nil {
			t.Fatalf("schema %d: %v", version, got)
		}
	}
}

func TestCDNBindingFeatures(t *testing.T) {
	all := []string{"cdn_bind_0.0.0.0:443", "cdn_bind_[2001:db8::1]:8443", "cdn_bind_[::]:443", "cdn_bind_[fe80::1%eth0]:443", "cdn_bind_127.0.0.1:0", "cdn_bind_[::ffff:127.0.0.1]:443", "cdn_bind_224.0.0.1:443", "cdn_bind_nope:443", "cdn_bind_0.0.0.0:443"}
	if got := probeFeatures(pb.Module_CDN, all); !slices.Equal(got, all[:3]) {
		t.Fatal(got)
	}
	if got := probeFeatures(pb.Module_PROXY, all); len(got) != 0 {
		t.Fatal(got)
	}
}
