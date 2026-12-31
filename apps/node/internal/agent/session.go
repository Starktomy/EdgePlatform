package agent

import (
	"bytes"
	"context"
	"errors"
	"log"
	"math/rand/v2"
	"os"
	"slices"
	"sync"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/release"
	"google.golang.org/protobuf/proto"
)

const maxPending = 256

var (
	errFrame        = errors.New("invalid or stale control frame")
	errDisconnected = errors.New("control stream interrupted")
	errRejected     = errors.New("unsupported control instruction rejected")
)

// Run owns the state lock, including when rotating credentials. Neither a
// transport error nor a server-provided message is logged verbatim.
func Run(ctx context.Context, dir string) error {
	return RunWithProxy(ctx, dir, "")
}

// RunWithProxy enables the local forward-proxy worker only on explicit opt-in.
func RunWithProxy(ctx context.Context, dir, proxyDir string) error {
	return RunWithWorkers(ctx, dir, proxyDir, "")
}

// RunWithWorkers enables only the local modules explicitly selected at startup.
func RunWithWorkers(ctx context.Context, dir, proxyDir, cdnDir string) error {
	return RunWithModules(ctx, dir, proxyDir, cdnDir, "")
}

func RunWithModules(ctx context.Context, dir, proxyDir, cdnDir, routingDir string) error {
	return runModules(ctx, dir, proxyDir, cdnDir, routingDir, false)
}

// RunWithAccess advertises a restricted router worker with no BGP support.
func RunWithAccess(ctx context.Context, dir, proxyDir, cdnDir, accessDir string) error {
	return runModules(ctx, dir, proxyDir, cdnDir, accessDir, true)
}

func runModules(ctx context.Context, dir, proxyDir, cdnDir, routingDir string, hostOnly bool) error {
	s, err := openStore(dir, false)
	if err != nil {
		return err
	}
	defer s.dir.Close()
	if proxyDir == "" && s.Proxy != nil {
		return errors.New("proxy state requires --proxy-state")
	}
	if proxyDir != "" {
		if err := prepareWorker(proxyDir); err != nil {
			return err
		}
		s.proxyDir = proxyDir
	}
	if cdnDir == "" && s.CDN != nil {
		return errors.New("CDN state requires --cdn-state")
	}
	if cdnDir != "" {
		if err := prepareWorker(cdnDir); err != nil {
			return err
		}
		s.cdnDir = cdnDir
	}
	if routingDir == "" && s.Routing != nil {
		return errors.New("routing state requires --routing-state")
	}
	if routingDir != "" {
		if err := prepareWorker(routingDir); err != nil {
			return err
		}
		s.routingDir = routingDir
		s.hostOnly = hostOnly
	}
	// Pairwise-check that all configured state directories are distinct.
	configuredDirs := make([]string, 0, 4)
	for _, candidate := range []string{dir, proxyDir, cdnDir, routingDir} {
		if candidate != "" {
			configuredDirs = append(configuredDirs, candidate)
		}
	}
	dirInfos := make([]os.FileInfo, len(configuredDirs))
	for i, d := range configuredDirs {
		info, err := os.Stat(d)
		if err != nil {
			return err
		}
		for j := 0; j < i; j++ {
			if os.SameFile(info, dirInfos[j]) {
				return errors.New("workers need separate state directories")
			}
		}
		dirInfos[i] = info
	}
	usage, err := newUsageQueue(s.dir.Name())
	if err != nil {
		return err
	}
	s.usage = usage
	access, err := newAccessQueue(s.dir.Name())
	if err != nil {
		return err
	}
	s.access = access
	leases := &leaseBroker{}
	s.leases = leases
	ingestCtx, stopIngest := context.WithCancel(ctx)
	var ingest sync.WaitGroup
	s.security = s.startSecurity()
	ingest.Add(1)
	go func() { defer ingest.Done(); s.security.run(ingestCtx) }()
	for _, worker := range []struct {
		dir    string
		access *accessQueue
		broker *leaseBroker
	}{{proxyDir, nil, leases}, {cdnDir, access, nil}} {
		if worker.dir == "" {
			continue
		}
		s.ingestReady.Store(worker.dir, false)
		attempted := make(chan struct{})
		ingest.Add(1)
		go func() {
			defer ingest.Done()
			s.superviseIngest(ingestCtx, worker.dir, worker.access, worker.broker, attempted)
		}()
		<-attempted
	}
	defer func() {
		stopIngest()
		ingest.Wait()
	}()

	boot := random(16)
	var index, failures int
	for ctx.Err() == nil {
		if s.Pending != nil || time.Now().Unix() >= s.RenewAfter {
			if err := s.renew(ctx); err != nil {
				if errors.Is(err, errWrite) || errors.Is(err, errState) {
					return err
				}
				if ctx.Err() != nil {
					break
				}
				log.Print("certificate renewal unavailable, retrying")
				wait(ctx, failures)
				failures++
				continue
			}
			log.Print("node certificate renewed")
			index, failures = 0, 0
		}
		target := s.Endpoints[index]
		conn, err := s.connect(target, false)
		if err != nil {
			return err
		}
		start := time.Now()
		session, cancel := context.WithDeadline(ctx, time.Unix(s.RenewAfter, 0))
		err = s.serve(session, pb.NewMachineControlClient(conn), boot)
		cancel()
		conn.Close()
		if errors.Is(err, errWrite) {
			return err
		}
		if ctx.Err() != nil || time.Now().Unix() >= s.RenewAfter {
			continue
		}
		if time.Since(start) > 15*time.Second {
			failures = 0
		}
		index = (slices.Index(s.Endpoints, target) + 1) % len(s.Endpoints)
		failures++
		log.Printf("control reconnect: %v (endpoint %d)", err, index+1)
		// Always try all alternatives before delaying the next pass.
		if failures%len(s.Endpoints) == 0 {
			wait(ctx, failures/len(s.Endpoints)-1)
		}
	}
	return ctx.Err()
}

func wait(ctx context.Context, failures int) {
	// Equal jitter, with a 30 second hard ceiling after repeated outages.
	delay := min(30*time.Second, 500*time.Millisecond<<min(failures, 6))
	select {
	case <-ctx.Done():
	case <-time.After(delay/2 + rand.N(delay/2)):
	}
}

func sameSession(a, b *pb.Session) bool {
	return a != nil && b != nil && a.Epoch == b.Epoch && bytes.Equal(a.SessionId, b.SessionId)
}

func (s *store) welcome(frame *pb.ControlFrame) error {
	w := frame.GetWelcome()
	if w == nil || !sameSession(frame.Session, w.Session) || len(w.Session.SessionId) != 16 ||
		w.Session.Epoch <= s.Epoch || w.HeartbeatSeconds == 0 || w.LeaseSeconds <= w.HeartbeatSeconds || w.LeaseSeconds > 3600 {
		return errFrame
	}
	list, err := endpoints(w.Endpoints, s.Endpoints)
	if err != nil {
		return errFrame
	}
	s.Endpoints = list
	s.Epoch = w.Session.Epoch
	return s.save()
}

func (s *store) serve(parent context.Context, client pb.MachineControlClient, boot []byte) (sessionErr error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// Cancelling the RPC unblocks Send and Recv even when a peer stops reading.
	watchdog := time.AfterFunc(rpcTimeout, cancel)
	defer watchdog.Stop()
	stream, err := client.Connect(ctx)
	if err != nil {
		return errDisconnected
	}
	hello := &pb.Hello{BootId: boot, AgentVersion: "edge-node/" + release.Version, Capabilities: []string{"link_probe", "security_v1"}}
	hello.Capabilities = append(hello.Capabilities, telemetryCapability)
	var replay []*pb.Result
	if s.proxyDir != "" {
		hello.Capabilities = append(hello.Capabilities, proxyCapability, singboxCapability)
		proxy := s.probeWorker(ctx, pb.Module_PROXY, s.proxyDir, false)
		if slices.Contains(proxy.GetFeatures(), policy.SingBox114Capability) {
			hello.Capabilities = append(hello.Capabilities, policy.SingBox114Capability)
		}
	}
	if s.cdnDir != "" {
		hello.Capabilities = append(hello.Capabilities, policy.CDNCapability)
	}
	if s.routingDir != "" {
		// Worker features and keys are checked separately on the live probe.
		hello.Capabilities = append(hello.Capabilities, netpolicy.HostCapability)
		if !s.hostOnly {
			hello.Capabilities = append(hello.Capabilities, "routing_bird_v1")
		}
	}
	for _, worker := range []*workerState{s.Proxy, s.CDN, s.Routing} {
		if worker == nil {
			continue
		}
		results, err := worker.results()
		if err != nil {
			return err
		}
		replay = append(replay, results...)
		for _, r := range results {
			hello.PendingReceipts = append(hello.PendingReceipts, r.ReceiptId)
		}
	}
	for _, r := range s.Receipts {
		hello.PendingReceipts = append(hello.PendingReceipts, r.ID)
	}
	if stream.Send(&pb.NodeFrame{Body: &pb.NodeFrame_Hello{Hello: hello}}) != nil {
		return errDisconnected
	}
	first, err := stream.Recv()
	if err != nil {
		return errDisconnected
	}
	start := time.Now()
	if err = s.welcome(first); err != nil {
		return err
	}
	w := first.GetWelcome()
	lease := time.Duration(w.LeaseSeconds) * time.Second
	until := start.Add(lease)
	watchdog.Reset(time.Until(until))
	log.Printf("control connected epoch=%d", s.Epoch)
	if s.leases != nil {
		s.leases.bind(client, w.Session)
		defer s.leases.unbind(client)
	}
	advertised114 := slices.Contains(hello.Capabilities, policy.SingBox114Capability)
	var sessionGoroutines sync.WaitGroup
	telemetryCtx, stopTelemetry := context.WithCancel(ctx)
	sessionGoroutines.Add(1)
	go func() {
		defer sessionGoroutines.Done()
		if s.reportTelemetry(telemetryCtx, client, boot, w.Session, advertised114) {
			cancel() // Renegotiate capabilities after a local worker upgrade or rollback.
		}
	}()
	uploadCtx, stopUpload := context.WithCancel(ctx)
	var uploadDone sync.WaitGroup
	if s.security != nil {
		uploadDone.Add(1)
		go func() { defer uploadDone.Done(); s.security.sync(uploadCtx, client, w.Session) }()
	}
	uploadDone.Add(2)
	go func() {
		defer uploadDone.Done()
		uploadUsage(uploadCtx, client, s.usage)
	}()
	go func() {
		defer uploadDone.Done()
		uploadAccess(uploadCtx, client, s.access)
	}()
	// Exactly one reader; this goroutine remains the only sender and writer
	// of persistent state. Bound the receive queue to a single control frame.
	frames := make(chan *pb.ControlFrame, 1)
	sessionGoroutines.Add(1)
	go func() {
		defer sessionGoroutines.Done()
		defer close(frames)
		for {
			f, err := stream.Recv()
			if err != nil {
				return
			}
			select {
			case frames <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	defer func() {
		cancel()
		stopTelemetry()
		stopUpload()
		uploadDone.Wait()
		sessionGoroutines.Wait()
	}()
	tick := time.NewTicker(time.Duration(w.HeartbeatSeconds) * time.Second)
	defer tick.Stop()
	send := func(r receipt) error {
		if ctx.Err() != nil || !time.Now().Before(until) {
			return errDisconnected
		}
		report := &pb.LinkReport{JobId: r.Job, Nonce: r.Nonce, ReceiptId: r.ID, ExecutedUnderEpoch: r.Epoch}
		if stream.Send(&pb.NodeFrame{Session: w.Session, Body: &pb.NodeFrame_LinkReport{LinkReport: report}}) != nil {
			return errDisconnected
		}
		return nil
	}
	for _, r := range s.Receipts {
		if err := send(r); err != nil {
			return err
		}
	}
	sendResult := func(r *pb.Result) error {
		if ctx.Err() != nil || !time.Now().Before(until) {
			return errDisconnected
		}
		if stream.Send(&pb.NodeFrame{Session: w.Session, Body: &pb.NodeFrame_Result{Result: r}}) != nil {
			return errDisconnected
		}
		return nil
	}
	for _, r := range replay {
		if err := sendResult(r); err != nil {
			return err
		}
	}
	// One background Fetch / Execute per module. The control loop owns
	// all writes to state.json and the authenticated stream.
	current := make(map[pb.Module]*pb.Instruction)
	successors := make(map[pb.Module]*pb.Instruction)
	completed := make(chan workerOutcome, 3)
	defer func() {
		cancel()
		for len(current) > 0 {
			// The RPC may already have completed when the stream broke.
			out := <-completed
			delete(current, out.module)
			if out.result != nil {
				if err := s.queueWorkerResult(out.result); err != nil && !errors.Is(sessionErr, errWrite) {
					sessionErr = err
				}
			}
		}
	}()
	var nonce uint64
	var sent time.Time
	for {
		select {
		case <-ctx.Done():
			return errDisconnected
		case out := <-completed:
			delete(current, out.module)
			if out.err != nil {
				if errors.Is(out.err, errWrite) {
					return out.err
				}
				// No definitive receipt. The controller may issue a new
				// release when the current operation's deadline is reached.
				if ctx.Err() == nil {
					log.Printf("worker %s outcome unresolved", out.module)
				}
			} else {
				if err := s.queueWorkerResult(out.result); err != nil {
					return err
				}
				if err := sendResult(out.result); err != nil {
					return err
				}
				if out.module == pb.Module_PROXY && advertised114 && out.result != nil &&
					out.result.State == pb.ResultState_FAILED &&
					(out.result.ErrorCode == "invalid_artifact" || out.result.ErrorCode == "invalid_proxy_artifact") {
					proxy := s.probeWorker(ctx, pb.Module_PROXY, s.proxyDir, false)
					if proxy.GetReachable() && proxy.GetBuildId() != "" &&
						!slices.Contains(proxy.GetFeatures(), policy.SingBox114Capability) {
						cancel() // Immediately renegotiate capabilities after a local worker rollback.
					}
				}
			}
			if next := successors[out.module]; next != nil && ctx.Err() == nil {
				if next.ExecuteBeforeUnix <= time.Now().Unix() {
					delete(successors, out.module)
				} else if s.hasWorkerOutboxRoom(out.module) {
					delete(successors, out.module)
					started, err := s.startWorker(ctx, client, w.Session, next, completed)
					if err != nil {
						return err
					}
					if started {
						current[out.module] = next
					}
				}
			}
		case <-tick.C:
			if !time.Now().Before(until) {
				return errDisconnected
			}
			if !sent.IsZero() {
				continue
			}
			nonce++
			sent = time.Now()
			beat := &pb.Heartbeat{Nonce: nonce}
			if stream.Send(&pb.NodeFrame{Session: w.Session, Body: &pb.NodeFrame_Heartbeat{Heartbeat: beat}}) != nil {
				return errDisconnected
			}
		case frame, ok := <-frames:
			if !ok || ctx.Err() != nil || !time.Now().Before(until) {
				return errDisconnected
			}
			if !sameSession(w.Session, frame.Session) {
				return errFrame
			}
			switch body := frame.Body.(type) {
			case *pb.ControlFrame_LeaseRenewed:
				if sent.IsZero() || body.LeaseRenewed.GetNonce() != nonce {
					return errFrame
				}
				// An arbitrarily delayed echo cannot extend the lease from
				// its arrival time. Use the local monotonic send timestamp.
				until = sent.Add(lease)
				sent = time.Time{}
				watchdog.Reset(time.Until(until))
			case *pb.ControlFrame_LinkProbe:
				r, err := s.probe(body.LinkProbe)
				if err != nil {
					return err
				}
				if err = send(r); err != nil {
					return err
				}
			case *pb.ControlFrame_ReceiptAck:
				if err = s.ack(body.ReceiptAck); err != nil {
					return err
				}
				for module, next := range successors {
					if current[module] != nil || !s.hasWorkerOutboxRoom(module) {
						continue
					}
					delete(successors, module)
					if next.ExecuteBeforeUnix <= time.Now().Unix() {
						continue
					}
					started, err := s.startWorker(ctx, client, w.Session, next, completed)
					if err != nil {
						return err
					}
					if started {
						current[module] = next
					}
				}
			case *pb.ControlFrame_Drain:
				return errDisconnected
			case *pb.ControlFrame_Instruction:
				module := body.Instruction.GetDesired().GetTarget().GetModule()
				if validCommand(body.Instruction, s.MachineID) && body.Instruction.ExecuteBeforeUnix <= time.Now().Unix() {
					continue
				}
				if prev := current[module]; prev != nil {
					if !proto.Equal(body.Instruction, prev) {
						if !validCommand(body.Instruction, s.MachineID) || !proto.Equal(body.Instruction.Desired.Target, prev.Desired.Target) ||
							body.Instruction.Desired.Revision <= prev.Desired.Revision || bytes.Equal(prev.OperationId, body.Instruction.OperationId) {
							return errRejected
						}
						// A full successor may arrive before the local deadline due
						// to clock skew. Run only the newest after its predecessor.
						if old := successors[module]; old == nil || old.Desired.Revision < body.Instruction.Desired.Revision {
							successors[module] = body.Instruction
						}
					}
					continue
				}
				started, err := s.startWorker(ctx, client, w.Session, body.Instruction, completed)
				if err != nil {
					return err
				}
				if started {
					current[module] = body.Instruction
				}
			default:
				return errFrame
			}
		}
	}
}

// A probe only echoes an opaque challenge. No subprocess, external network
// lookup, file path, or deployment command is accepted from the control plane.
func (s *store) probe(p *pb.LinkProbe) (receipt, error) {
	if p == nil || len(p.JobId) != 16 || len(p.Nonce) != 32 || p.DeadlineUnix <= time.Now().Unix() {
		return receipt{}, errFrame
	}
	for _, r := range s.Receipts {
		if bytes.Equal(r.Job, p.JobId) {
			if !bytes.Equal(r.Nonce, p.Nonce) {
				return receipt{}, errFrame
			}
			return r, nil
		}
	}
	if len(s.Receipts) >= maxPending {
		return receipt{}, errFrame
	}
	r := receipt{Job: p.JobId, Nonce: p.Nonce, ID: random(16), Epoch: s.Epoch}
	s.Receipts = append(s.Receipts, r)
	return r, s.save()
}

func (s *store) hasWorkerOutboxRoom(module pb.Module) bool {
	slot := s.Proxy
	if module == pb.Module_CDN {
		slot = s.CDN
	} else if module == pb.Module_ROUTING {
		slot = s.Routing
	}
	return slot == nil || len(slot.Outbox) < maxWorkerReceipts
}

func (s *store) ack(a *pb.ReceiptAck) error {
	if a == nil || len(a.ReceiptId) != 16 {
		return errFrame
	}
	switch a.Disposition {
	case pb.Disposition_RETRY:
		return errDisconnected
	case pb.Disposition_STORED, pb.Disposition_DUPLICATE, pb.Disposition_SUPERSEDED, pb.Disposition_QUARANTINE:
	default:
		return errFrame
	}
	for _, w := range []*workerState{s.Proxy, s.CDN, s.Routing} {
		if ok, err := s.workerAck(w, a.ReceiptId); ok || err != nil {
			return err
		}
	}
	for i, r := range s.Receipts {
		if bytes.Equal(r.ID, a.ReceiptId) {
			s.Receipts = slices.Delete(s.Receipts, i, i+1)
			return s.save()
		}
	}
	return nil // duplicate acknowledgement
}
