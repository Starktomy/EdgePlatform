package machinestream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type incoming struct {
	frame *pb.NodeFrame
	err   error
}

type transport struct {
	input  chan incoming
	output chan *pb.ControlFrame
	sent   chan error
}

// gRPC permits one reader and one writer. Keep back pressure all the way to
// the transport and bound both directions by the local monotonic lease.
// Returning from Connect closes the underlying RPC and unblocks Recv/Send.
func transportFor(ctx context.Context, stream pb.MachineControl_ConnectServer) *transport {
	p := &transport{input: make(chan incoming), output: make(chan *pb.ControlFrame), sent: make(chan error)}
	go func() {
		for {
			f, err := stream.Recv()
			select {
			case p.input <- incoming{f, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case frame := <-p.output:
				err := stream.Send(frame)
				select {
				case p.sent <- err:
				case <-ctx.Done():
					return
				}
				if err != nil {
					return
				}
			}
		}
	}()
	return p
}

func (p *transport) send(ctx context.Context, c *session, f *pb.ControlFrame) error {
	f.Session = c.wire
	ctx, cancel := context.WithDeadline(ctx, c.until)
	defer cancel()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.output <- f:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-p.sent:
		return err
	}
}

// Connect is called only after transport authentication. The peer identity
// comes exclusively from the verified certificate, never from Hello.
func (s *Service) Connect(machineID, certDigest []byte, stream pb.MachineControl_ConnectServer) error {
	if len(machineID) != 16 || len(certDigest) != 32 {
		return errIdentity
	}
	if len(s.owner) != 16 || s.db == nil || s.heartbeat <= 0 || s.lease <= s.heartbeat || s.lease > math.MaxUint32*time.Second {
		return status.Error(codes.FailedPrecondition, "invalid control session configuration")
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	p := transportFor(ctx, stream)
	err := s.serve(ctx, p, machineID, certDigest)
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	// Do not expose storage errors or database details to the peer.
	return status.Error(codes.Unavailable, "control session unavailable")
}

func (s *Service) serve(ctx context.Context, p *transport, machineID, certDigest []byte) error {
	c, err := s.handshake(ctx, p, machineID, certDigest)
	if err != nil {
		return err
	}
	defer s.release(c)
	seconds := func(d time.Duration) uint32 { return uint32((d + time.Second - 1) / time.Second) }
	welcome := &pb.Welcome{Session: c.wire, HeartbeatSeconds: seconds(s.heartbeat), LeaseSeconds: seconds(s.lease), Endpoints: slices.Clone(s.endpoints())}
	if err := p.send(ctx, c, &pb.ControlFrame{Body: &pb.ControlFrame_Welcome{Welcome: welcome}}); err != nil {
		return err
	}

	tick := time.NewTicker(min(s.heartbeat, time.Second))
	defer tick.Stop()
	// Give a reconnecting peer a chance to forward durable receipts before
	// reissuing probes. The periodic scan handles partial recovery or silence.
	poll := !c.recovering
	for {
		req, cancel := context.WithDeadline(ctx, c.until)
		frame, err := s.step(req, p, c, tick.C, poll)
		cancel()
		if err != nil {
			return err
		}
		poll = frame.GetReceiptAck() != nil && len(c.inFlight) == 0
		if frame != nil {
			if err := p.send(ctx, c, frame); err != nil {
				return err
			}
		}
	}
}

func (s *Service) handshake(ctx context.Context, p *transport, machineID, certDigest []byte) (*session, error) {
	ctx, cancel := context.WithTimeout(ctx, min(s.lease, 10*time.Second))
	defer cancel()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case m := <-p.input:
		if m.err != nil {
			return nil, m.err
		}
		h := m.frame.GetHello()
		if m.frame.GetSession() != nil || len(h.GetBootId()) != 16 || h.GetAgentVersion() == "" || len(h.AgentVersion) > 128 {
			return nil, status.Error(codes.InvalidArgument, "expected machine hello")
		}
		c, err := s.acquire(ctx, machineID, certDigest)
		if err != nil {
			return nil, err
		}
		if err := s.saveCapabilities(ctx, c, h.Capabilities); err != nil {
			s.release(c)
			return nil, err
		}
		c.recovering = len(h.PendingReceipts) > 0
		c.cdn = slices.Contains(h.Capabilities, policy.CDNCapability)
		c.forwardProxy = slices.Contains(h.Capabilities, "proxy_forward_v1")
		c.singbox = slices.Contains(h.Capabilities, "singbox_v1")
		c.singbox114 = slices.Contains(h.Capabilities, policy.SingBox114Capability)
		c.routing = slices.Contains(h.Capabilities, "routing_bird_v1") || slices.Contains(h.Capabilities, "host_network_v1")
		return c, nil
	}
}

func (s *Service) step(ctx context.Context, p *transport, c *session, tick <-chan time.Time, poll bool) (*pb.ControlFrame, error) {
	if poll {
		return s.nextTask(ctx, c)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-tick:
		return s.nextTask(ctx, c)
	case m := <-p.input:
		if m.err != nil {
			return nil, m.err
		}
		session := m.frame.GetSession()
		if session.GetEpoch() != c.wire.Epoch || !bytes.Equal(session.GetSessionId(), c.wire.SessionId) {
			return nil, errStale
		}
		switch {
		case m.frame.GetHeartbeat() != nil:
			if err := s.active(ctx, c, true, nil); err != nil {
				return nil, err
			}
			echo := &pb.Heartbeat{Nonce: m.frame.GetHeartbeat().Nonce}
			return &pb.ControlFrame{Body: &pb.ControlFrame_LeaseRenewed{LeaseRenewed: echo}}, nil
		case m.frame.GetLinkReport() != nil:
			return s.acknowledge(ctx, c, m.frame.GetLinkReport())
		case m.frame.GetResult() != nil:
			if m.frame.GetResult().GetRequested().GetTarget().GetModule() == pb.Module_CDN {
				return s.cdnReceipt(ctx, c, m.frame.GetResult())
			}
			if m.frame.GetResult().GetRequested().GetTarget().GetModule() == pb.Module_ROUTING {
				return s.routingReceipt(ctx, c, m.frame.GetResult())
			}
			return s.proxyReceipt(ctx, c, m.frame.GetResult())
		default:
			return nil, status.Error(codes.InvalidArgument, "unsupported control frame")
		}
	}
}

// An instruction deadline belongs to one module, not to the machine lease.
// Keep revision watermarks to prevent an expired instruction from replaying.
func (c *session) expirePending(now int64) {
	for _, slot := range []**pb.Instruction{&c.proxyPending, &c.routingPending, &c.cdnPending} {
		if op := *slot; op != nil && op.ExecuteBeforeUnix <= now {
			*slot = nil
		}
	}
}

func (s *Service) nextTask(ctx context.Context, c *session) (*pb.ControlFrame, error) {
	// Only one release per module can be outstanding. A slow CDN deployment
	// must not delay proxy credential revocation on the same machine.
	c.expirePending(time.Now().Unix())
	work, err := s.pendingTasks(ctx, c)
	if err != nil {
		return nil, err
	}
	for _, task := range []struct {
		due  bool
		next func(context.Context, *session) (*pb.Instruction, error)
	}{
		{work.forward, s.nextProxyRelease},
		{work.singbox, s.nextSingboxRelease},
		{work.routing, s.nextRoutingRelease},
		{work.cdn, s.nextCDNRelease},
	} {
		if !task.due {
			continue
		}
		i, err := task.next(ctx, c)
		if err != nil {
			return nil, err
		}
		if i != nil {
			return &pb.ControlFrame{Body: &pb.ControlFrame_Instruction{Instruction: i}}, nil
		}
	}
	if work.probe {
		return s.dispatch(ctx, c)
	}
	return nil, nil
}
