package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyUnavailablePreservesCDNAndHeartbeat(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	dir := filepath.Join(filepath.Dir(a.dir), "proxy")
	check(t, prepareWorker(dir))
	cdnDir := filepath.Join(filepath.Dir(a.dir), "cdn")
	check(t, prepareWorker(cdnDir))
	cdnSocket := filepath.Join(cdnDir, "worker.sock")
	l, err := net.Listen("unix", cdnSocket)
	check(t, err)
	defer l.Close()
	check(t, os.Chmod(cdnSocket, 0600))
	started, canceled, heartbeat := make(chan struct{}), make(chan struct{}), make(chan struct{})
	server := grpc.NewServer()
	defer server.Stop()
	local.RegisterWorkloadServer(server, testWorker{execute: func(ctx context.Context, req *local.ExecuteRequest) (*pb.Result, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}})
	go server.Serve(l)
	cdn, _ := snapshot(t, a.id)
	cdn.Desired.Target = &pb.Target{Module: pb.Module_CDN, AssignmentId: random(16), ResourceId: random(16)}
	plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{Transport: artifact.Listener_TCP, Port: 443, Address: []byte{127, 0, 0, 1}}}}
	planData, err := proto.Marshal(plan)
	check(t, err)
	content := sha256.Sum256(planData)
	cdn.Desired.ContentSha256 = content[:]
	cdnData, err := proto.Marshal(&artifact.Manifest{MachineId: a.id, Desired: cdn.Desired, SchemaVersion: 1, ExpiresAtMs: cdn.ExecuteBeforeUnix * 1000, Payload: &artifact.Manifest_Cdn{Cdn: plan}})
	check(t, err)
	digest := sha256.Sum256(cdnData)
	cdn.ArtifactSha256 = digest[:]
	i, data := snapshot(t, a.id)
	a.fetch = func(req *pb.ArtifactRequest, stream pb.MachineControl_FetchServer) error {
		if req.Target.Module == pb.Module_CDN {
			return stream.Send(&pb.Chunk{Data: cdnData})
		}
		sealed, err := device.SealProxy(data, clientCert(stream.Context()).PublicKey.(ed25519.PublicKey), a.id)
		if err != nil {
			return err
		}
		return stream.Send(&pb.Chunk{Data: sealed})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a.stream = func(conn pb.MachineControl_ConnectServer) error {
		if _, err := conn.Recv(); err != nil {
			return err
		}
		w := welcome(1)
		if err := conn.Send(w); err != nil {
			return err
		}
		if err := conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_Instruction{Instruction: cdn}}); err != nil {
			return err
		}
		select {
		case <-started:
		case <-conn.Context().Done():
			return conn.Context().Err()
		}
		if err := conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_Instruction{Instruction: i}}); err != nil {
			return err
		}
		frame, err := conn.Recv()
		if err != nil {
			return err
		}
		if frame.GetHeartbeat() != nil {
			close(heartbeat)
		}
		<-conn.Context().Done()
		return conn.Context().Err()
	}
	done := make(chan error, 1)
	go func() { done <- RunWithWorkers(ctx, a.dir, dir, cdnDir) }()

	select {
	case <-heartbeat:
		cancel()
		<-done
	case <-canceled:
		cancel()
		<-done
		t.Fatal("proxy transport failure interrupted CDN")
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("control heartbeat stalled")
	}
}

func TestIngestRebindAndDegradedHealth(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	path := filepath.Join(dir, "ingest.sock")
	check(t, os.WriteFile(path, []byte("owned file"), 0600))
	w := &healthWorkload{module: pb.Module_PROXY, buildID: "edge-proxy", status: &pb.Health{Ready: true, Active: activeVersion(pb.Module_PROXY)}}
	stop := startHealthWorker(t, dir, w)
	defer stop()
	s := &store{proxyDir: dir}
	attempted := make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.superviseIngest(ctx, dir, nil, nil, attempted) }()
	defer func() { cancel(); <-done }()
	<-attempted
	if got := s.probeWorkerHealth(ctx, pb.Module_PROXY, dir); got.Ready || got.ReasonCode != "ingest_unavailable" {
		t.Fatal(got)
	}
	check(t, os.Remove(path))
	checkBound := func() {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if conn, err := dialWorker(ctx, path); err == nil {
				conn.Close()
				if s.probeWorkerHealth(ctx, pb.Module_PROXY, dir).Ready {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("ingest did not recover")
	}
	checkBound()
	check(t, os.Remove(path))
	checkBound()
}

func TestDegradedRoutingDiagnosticsAndPublicProtocols(t *testing.T) {
	dir := t.TempDir()
	check(t, os.Chmod(dir, 0700))
	h := &pb.Health{Active: activeVersion(pb.Module_ROUTING), BirdFibCount: 51, KernelFibCount: 50, ReasonCode: "kernel_fib_mismatch", RoutingPeers: []*pb.RoutingPeerSample{{PeerId: random(16), State: "established", KernelExportedCount: 51}}}
	w := &healthWorkload{module: pb.Module_ROUTING, buildID: "edge-router", status: h}
	stop := startHealthWorker(t, dir, w)
	defer stop()
	s := &store{}
	if got := s.probeWorkerHealth(t.Context(), pb.Module_ROUTING, dir); got.Ready || len(got.RoutingPeers) != 1 || got.ReasonCode != h.ReasonCode {
		t.Fatal(got)
	}
	h.RoutingPeers[0].PeerId = nil
	if got := s.probeWorkerHealth(t.Context(), pb.Module_ROUTING, dir); got.Ready || len(got.RoutingPeers) != 0 || got.ReasonCode != "invalid_routing_sample" {
		t.Fatal(got)
	}
	reported := []string{"http", "socks5", "tcp", "disconnect", "singbox_v1", "singbox_v114", "shadowtls", "public_egress", "ipv6", "anytls", "hysteria", "hysteria2", "mieru", "naive", "shadowsocks", "trojan", "tuic", "vless", "vmess"}
	if got := probeFeatures(pb.Module_PROXY, reported); len(got) != len(reported) {
		t.Fatal(got)
	}
}
