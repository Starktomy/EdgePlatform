package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

func (a *testAPI) Fetch(req *pb.ArtifactRequest, stream pb.MachineControl_FetchServer) error {
	return a.fetch(req, stream)
}

func snapshot(t *testing.T, id []byte) (*pb.Instruction, []byte) {
	t.Helper()
	until := time.Now().Add(time.Minute)
	plan := &artifact.ProxyPlan{Access: &access.AccessBundle{AssignmentId: id, Revision: 8, FullSnapshot: true, ExpiresAtMs: until.UnixMilli()}}
	for n, protocol := range []string{"http", "socks5"} {
		l := &artifact.Listener{Transport: artifact.Listener_TCP, Port: uint32(5000 + n), Address: []byte{127, 0, 0, 1}}
		plan.Inbounds = append(plan.Inbounds, &artifact.Inbound{RealmId: id, EndpointId: random(16), Protocol: protocol, LinkTransport: "tcp", SecurityMode: "none", Listener: l})
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	check(t, err)
	digest := sha256.Sum256(raw)
	v := &pb.Version{Target: &pb.Target{Module: pb.Module_PROXY, ResourceId: id, AssignmentId: id}, Revision: 8, ContentSha256: digest[:]}
	manifest := &artifact.Manifest{MachineId: id, Desired: v, SchemaVersion: 1, ExpiresAtMs: until.UnixMilli(), Payload: &artifact.Manifest_Proxy{Proxy: plan}}
	raw, err = proto.Marshal(manifest)
	check(t, err)
	hash := sha256.Sum256(raw)
	return &pb.Instruction{JobId: random(16), OperationId: random(16), ArtifactId: random(16), ArtifactSha256: hash[:], Desired: v,
		FullSnapshot: true, Phase: pb.Phase_APPLY, CoordinatorEpoch: 15, ExecuteBeforeUnix: until.Unix()}, raw
}

type testWorker struct {
	local.UnimplementedWorkloadServer
	execute func(context.Context, *local.ExecuteRequest) (*pb.Result, error)
}

func (w testWorker) Execute(ctx context.Context, req *local.ExecuteRequest) (*pb.Result, error) {
	return w.execute(ctx, req)
}

func TestProxyControlAndWorker(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	dir := filepath.Join(filepath.Dir(a.dir), "proxy")
	check(t, prepareWorker(dir))
	socket := filepath.Join(dir, "worker.sock")
	listener, err := net.Listen("unix", socket)
	check(t, err)
	check(t, os.Chmod(socket, 0600))

	// Keep a real local CDN Execute pending during the proxy deployment.
	// A lost session cancels that call without manufacturing a failure receipt.
	cdnDir := filepath.Join(filepath.Dir(a.dir), "cdn")
	check(t, prepareWorker(cdnDir))
	cdnSocket := filepath.Join(cdnDir, "worker.sock")
	cdnListener, err := net.Listen("unix", cdnSocket)
	check(t, err)
	check(t, os.Chmod(cdnSocket, 0600))
	cdnStarted := make(chan struct{})
	cdnServer := grpc.NewServer()
	defer cdnServer.Stop()
	local.RegisterWorkloadServer(cdnServer, testWorker{execute: func(ctx context.Context, req *local.ExecuteRequest) (*pb.Result, error) {
		close(cdnStarted)
		<-ctx.Done()
		return nil, ctx.Err()
	}})
	go cdnServer.Serve(cdnListener)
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
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	started, proceed := make(chan struct{}), make(chan struct{})
	var executions atomic.Int32
	worker := grpc.NewServer()
	defer worker.Stop()
	local.RegisterWorkloadServer(worker, testWorker{execute: func(ctx context.Context, req *local.ExecuteRequest) (*pb.Result, error) {
		if executions.Add(1) != 1 {
			return nil, errors.New("unexpected repeated execution")
		}
		if !proto.Equal(req.Instruction, i) || req.SessionEpoch != 1 || req.SchemaVersion != 1 || !bytes.Equal(req.LocalHandle, i.ArtifactSha256) {
			return nil, errors.New("wrong local request")
		}
		name := filepath.Join(dir, "artifacts", hex.EncodeToString(i.ArtifactSha256))
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, data) || privatePath(name, 0600) != nil {
			return nil, errors.New("missing private artifact")
		}
		close(started)
		select {
		case <-proceed:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &pb.Result{ReceiptId: random(16), Requested: i.Desired, Active: i.Desired, State: pb.ResultState_VERIFIED, OperationId: i.OperationId, CoordinatorEpoch: i.CoordinatorEpoch, ExecutedUnderEpoch: req.SessionEpoch}, nil
	}})
	go worker.Serve(listener)

	var address atomic.Value
	var fetches atomic.Int32
	a.fetch = func(req *pb.ArtifactRequest, stream pb.MachineControl_FetchServer) error {
		if proto.Equal(req.Target, cdn.Desired.Target) && bytes.Equal(req.ArtifactId, cdn.ArtifactId) {
			return stream.Send(&pb.Chunk{Data: cdnData})
		}
		fetches.Add(1)
		p, _ := peer.FromContext(stream.Context())
		cert := clientCert(stream.Context())
		if cert == nil || p.Addr.String() != address.Load() || !bytes.Equal(req.ArtifactId, i.ArtifactId) ||
			!proto.Equal(req.Target, i.Desired.Target) || req.Offset != 0 {
			return errors.New("wrong authenticated Fetch")
		}
		sealed, err := device.SealProxy(data, cert.PublicKey.(ed25519.PublicKey), a.id)
		if err != nil {
			return err
		}
		for off := 0; off < len(sealed); off += 37 {
			if err = stream.Send(&pb.Chunk{Offset: uint64(off), Data: sealed[off:min(off+37, len(sealed))]}); err != nil {
				return err
			}
		}
		return nil
	}

	var mu sync.Mutex
	var epoch uint64
	var previous *pb.Result
	var streamErr error
	a.stream = func(conn pb.MachineControl_ConnectServer) error {
		mu.Lock()
		defer mu.Unlock()
		fail := func(reason string) error { streamErr = errors.New(reason); cancel(); return streamErr }
		epoch++
		f, err := conn.Recv()
		h := f.GetHello()
		if err != nil || !slices.Contains(h.GetCapabilities(), proxyCapability) || !slices.Contains(h.Capabilities, singboxCapability) || !slices.Contains(h.Capabilities, "link_probe") {
			return fail("missing capability")
		}
		p, _ := peer.FromContext(conn.Context())
		address.Store(p.Addr.String())
		w := welcome(epoch)
		if conn.Send(w) != nil {
			return fail("welcome failed")
		}
		sendAck := func(id []byte) error {
			return conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: &pb.ReceiptAck{ReceiptId: id, Disposition: pb.Disposition_STORED}}})
		}
		switch epoch {
		case 1:
			if conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_Instruction{Instruction: cdn}}) != nil {
				return fail("CDN instruction failed")
			}
			select {
			case <-cdnStarted:
			case <-conn.Context().Done():
				return fail("CDN worker never started")
			}
			if conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_Instruction{Instruction: i}}) != nil {
				return fail("instruction failed")
			}
			select {
			case <-started:
			case <-conn.Context().Done():
				return fail("worker never started")
			}
			probe := &pb.LinkProbe{Nonce: random(32), JobId: random(16), DeadlineUnix: time.Now().Unix() + 10}
			if conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_LinkProbe{LinkProbe: probe}}) != nil {
				return fail("probe write failed")
			}
			// Hold Execute open until both the heartbeat and the read-only
			// probe pass through the original authenticated session.
			gotBeat, gotProbe := false, false
			for !gotBeat || !gotProbe {
				f, err = conn.Recv()
				if err != nil || !sameSession(f.Session, w.Session) {
					return fail("stream stalled during Execute")
				}
				switch {
				case f.GetLinkReport() != nil:
					if !bytes.Equal(f.GetLinkReport().Nonce, probe.Nonce) || sendAck(f.GetLinkReport().ReceiptId) != nil {
						return fail("probe acknowledgement failed")
					}
					gotProbe = true
				case f.GetHeartbeat() != nil:
					if conn.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_LeaseRenewed{LeaseRenewed: f.GetHeartbeat()}}) != nil {
						return fail("lease write failed")
					}
					gotBeat = true
				default:
					return fail("unexpected message before worker completion")
				}
			}
			close(proceed)
			f, err = conn.Recv()
			previous = f.GetResult()
			if err != nil || !validWorkerResult(previous, i, 1) || previous.State != pb.ResultState_VERIFIED {
				return fail("missing verified result")
			}
			return nil // lost acknowledgement
		case 2:
			if len(h.PendingReceipts) != 1 || !bytes.Equal(h.PendingReceipts[0], previous.ReceiptId) {
				return fail("missing proxy outbox")
			}
			f, err = conn.Recv()
			if err != nil || !sameSession(f.Session, w.Session) || !proto.Equal(f.GetResult(), previous) {
				return fail("result mutated across sessions")
			}
			if sendAck(previous.ReceiptId) != nil {
				return fail("result ACK failed")
			}
			f, err = conn.Recv()
			if err != nil || f.GetHeartbeat() == nil {
				return fail("missing heartbeat after replay")
			}
			cancel()
			return nil
		default:
			return fail("unexpected third session")
		}
	}
	err = RunWithWorkers(ctx, a.dir, dir, cdnDir)
	mu.Lock()
	defer mu.Unlock()
	check(t, streamErr)
	if !errors.Is(err, context.Canceled) || epoch != 2 || fetches.Load() != 1 || executions.Load() != 1 {
		t.Fatalf("run failed: %v sessions=%d fetches=%d executions=%d", err, epoch, fetches.Load(), executions.Load())
	}
	st, err := openStore(a.dir, false)
	check(t, err)
	defer st.dir.Close()
	if st.CDN == nil || len(st.CDN.Outbox) != 0 || !proto.Equal(st.CDN.Latest, cdn) {
		t.Fatal("uncertain CDN execution reported as completed or high-water mark lost")
	}
	if st.Proxy == nil || len(st.Proxy.Outbox) != 0 || !proto.Equal(st.Proxy.Latest, i) {
		t.Fatal("ACK or high-water mark not persisted")
	}
}
