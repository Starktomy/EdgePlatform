package routing

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/release"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type workService struct {
	local.UnimplementedWorkloadServer
	worker *Worker
}

func (s *workService) Describe(context.Context, *local.DescribeRequest) (*local.Capabilities, error) {
	features := []string{"wireguard_kernel", netpolicy.HostCapability, s.worker.accessFeature()}
	if !s.worker.speaker.HostOnly {
		features = append(features, "bird", "routing_v1", "ecmp", "rpki", "kernel_fib")
	}
	return &local.Capabilities{Module: control.Module_ROUTING, BuildId: "edge-router/" + release.Version,
		Features:       features,
		SchemaVersions: []uint32{1}}, nil
}

func (s *workService) Execute(ctx context.Context, req *local.ExecuteRequest) (*control.Result, error) {
	return s.worker.Execute(ctx, req)
}

func (s *workService) Status(ctx context.Context, req *local.StatusRequest) (*local.StatusResponse, error) {
	health := s.worker.Status(ctx)
	if req.GetTarget() != nil && health.Active != nil && !proto.Equal(req.Target, health.Active.Target) {
		health.Ready = false
		health.ReasonCode = "target_mismatch"
	}
	response := &local.StatusResponse{Health: health}
	if s.worker.mu.TryLock() {
		defer s.worker.mu.Unlock()
		if result := s.worker.result; len(result.GetReceiptId()) == 16 && proto.Equal(result.Active, health.Active) {
			response.RecoveryResults = []*control.Result{result}
		}
	}
	return response, nil
}

func (s *workService) Probe(ctx context.Context, req *local.ProbeRequest) (*local.ProbeResult, error) {
	status, _ := s.Status(ctx, &local.StatusRequest{Target: req.GetExpected().GetTarget()})
	health := status.GetHealth()
	if !proto.Equal(health.GetActive(), req.GetExpected()) {
		health.Ready = false
		health.ReasonCode = "version_mismatch"
	}
	return &local.ProbeResult{Health: health, EvidenceSha256: health.GetActive().GetContentSha256()}, nil
}

func (s *workService) Drain(context.Context, *local.DrainRequest) (*local.DrainState, error) {
	s.worker.Drain()
	return &local.DrainState{Accepting: false, UsageFlushed: true}, nil
}

func (w *Worker) Serve(ctx context.Context) error {
	socket := filepath.Join(w.dir, "worker.sock")
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
			return errors.New("unsafe router worker socket")
		}
		if err = os.Remove(socket); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(4<<20), grpc.MaxSendMsgSize(1<<20), grpc.MaxConcurrentStreams(8))
	local.RegisterWorkloadServer(server, &workService{worker: w})
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	stopSampling := w.startSampling(ctx)
	defer stopSampling()
	err = server.Serve(privateListener{listener})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

type privateListener struct{ *net.UnixListener }

func (l privateListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := conn.SyscallConn()
		var peer *syscall.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
		}
		if err == nil && peer != nil && int(peer.Uid) == os.Geteuid() {
			return conn, nil
		}
		_ = conn.Close()
	}
}
