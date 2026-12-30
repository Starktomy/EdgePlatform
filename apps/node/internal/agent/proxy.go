package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// Keep control state bounded even if an API never acknowledges results.
// Serialized protobufs retain the exact receipt, evidence and execution epoch.
const (
	maxWorkerReceipts = 2
	maxResult         = (256 << 10) - 256
)

type workerState struct {
	Latest *pb.Instruction
	Outbox [][]byte `json:",omitempty"`
}

type workerJob struct {
	instruction   *pb.Instruction
	session       *pb.Session
	dir           string
	machine, seed []byte
}
type workerOutcome struct {
	module pb.Module
	result *pb.Result
	err    error
}

func validCommand(i *pb.Instruction, machine []byte) bool {
	if i == nil {
		return false
	}
	v := i.GetDesired()
	t := v.GetTarget()
	proxy := t.GetModule() == pb.Module_PROXY && bytes.Equal(t.ResourceId, machine) && bytes.Equal(t.AssignmentId, machine)
	routing := t.GetModule() == pb.Module_ROUTING && bytes.Equal(t.ResourceId, machine) && len(t.AssignmentId) == 16 && i.Routing != nil
	return len(machine) == 16 && (proxy || routing || policy.CDNTarget(t)) &&
		i.Phase == pb.Phase_APPLY && (routing || i.Routing == nil) && i.FullSnapshot && i.BaseRevision == 0 &&
		i.CoordinatorEpoch != 0 && v.Revision != 0 && len(v.ContentSha256) == sha256.Size &&
		len(i.ArtifactSha256) == sha256.Size && len(i.ArtifactId) == 16 &&
		len(i.JobId) == 16 && len(i.OperationId) == 16 && i.ExecuteBeforeUnix > 0 &&
		len(i.ProtoReflect().GetUnknown()) == 0 && len(v.ProtoReflect().GetUnknown()) == 0 && len(t.ProtoReflect().GetUnknown()) == 0
}

func validWorkerResult(r *pb.Result, i *pb.Instruction, epoch uint64) bool {
	if i == nil || r == nil || len(r.ReceiptId) != 16 || !bytes.Equal(r.OperationId, i.OperationId) ||
		!proto.Equal(r.Requested, i.Desired) || len(r.BackboneKeys) > 0 ||
		r.ExecutedUnderEpoch != epoch || r.CoordinatorEpoch != i.CoordinatorEpoch {
		return false
	}
	if policy.CDNTarget(i.GetDesired().GetTarget()) {
		return policy.ValidCDNReceipt(r, i)
	}
	if len(r.ProtoReflect().GetUnknown()) > 0 || (r.Active != nil && len(r.Active.ProtoReflect().GetUnknown()) > 0) {
		return false
	}
	switch r.State {
	case pb.ResultState_VERIFIED:
		return r.ErrorCode == "" && proto.Equal(r.Active, i.Desired) &&
			(len(r.EvidenceSha256) == 0 || bytes.Equal(r.EvidenceSha256, i.Desired.ContentSha256)) &&
			(r.Access == nil || r.Access.AccessRevision == i.Desired.Revision && bytes.Equal(r.Access.ActiveDigest, i.Desired.ContentSha256))
	case pb.ResultState_FAILED:
		return r.ErrorCode != "" && len(r.ErrorCode) <= 64 &&
			(r.Active == nil || (proto.Equal(r.Active.Target, i.Desired.Target) && r.Active.Revision > 0))
	}
	return false
}

func (p *workerState) results() ([]*pb.Result, error) {
	results := make([]*pb.Result, 0, len(p.Outbox))
	for _, raw := range p.Outbox {
		r := new(pb.Result)
		if len(raw) > maxResult || proto.Unmarshal(raw, r) != nil {
			return nil, errState
		}
		results = append(results, r)
	}
	return results, nil
}

func (p *workerState) valid(id []byte, epoch uint64, module pb.Module) bool {
	if !validCommand(p.Latest, id) || p.Latest.Desired.Target.Module != module || len(p.Outbox) > maxWorkerReceipts {
		return false
	}
	results, err := p.results()
	if err != nil {
		return false
	}
	for _, r := range results {
		if len(r.ReceiptId) != 16 || len(r.OperationId) != 16 || r.ExecutedUnderEpoch == 0 ||
			r.ExecutedUnderEpoch > epoch || r.CoordinatorEpoch == 0 ||
			!proto.Equal(r.GetRequested().GetTarget(), p.Latest.Desired.Target) ||
			r.Requested.Revision > p.Latest.Desired.Revision ||
			(r.State != pb.ResultState_FAILED && r.State != pb.ResultState_VERIFIED) {
			return false
		}
	}
	return true
}

func (s *store) workerAck(p *workerState, id []byte) (bool, error) {
	if p == nil {
		return false, nil
	}
	results, err := p.results()
	if err != nil {
		return false, err
	}
	for n, r := range results {
		if bytes.Equal(r.ReceiptId, id) {
			p.Outbox = slices.Delete(p.Outbox, n, n+1)
			return true, s.save()
		}
	}
	return false, nil
}

func (s *store) queueWorkerResult(r *pb.Result) error {
	p := s.Proxy
	switch r.GetRequested().GetTarget().GetModule() {
	case pb.Module_CDN:
		p = s.CDN
	case pb.Module_ROUTING:
		p = s.Routing
	}
	if p == nil {
		return errFrame
	}
	if !validWorkerResult(r, p.Latest, s.Epoch) || len(p.Outbox) >= maxWorkerReceipts {
		return errFrame
	}
	for _, probe := range s.Receipts {
		if bytes.Equal(probe.ID, r.ReceiptId) {
			return errFrame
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
		for _, old := range results {
			if bytes.Equal(old.ReceiptId, r.ReceiptId) {
				return errFrame
			}
		}
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil || len(raw) > maxResult {
		return errFrame
	}
	p.Outbox = append(p.Outbox, raw)
	return s.save()
}

func (s *store) startWorker(ctx context.Context, client pb.MachineControlClient, session *pb.Session, i *pb.Instruction, done chan<- workerOutcome) (bool, error) {
	slot, dir := &s.Proxy, s.proxyDir
	module := i.GetDesired().GetTarget().GetModule()
	if module == pb.Module_CDN {
		slot, dir = &s.CDN, s.cdnDir
	} else if module == pb.Module_ROUTING {
		slot, dir = &s.Routing, s.routingDir
	}
	if dir == "" || !validCommand(i, s.MachineID) || i.ExecuteBeforeUnix <= time.Now().Unix() {
		return false, errRejected
	}
	if *slot == nil {
		*slot = new(workerState)
	}
	p := *slot
	if prev := p.Latest; prev != nil {
		if !proto.Equal(i.Desired.Target, prev.Desired.Target) || i.Desired.Revision < prev.Desired.Revision ||
			(i.Desired.Revision == prev.Desired.Revision && (!proto.Equal(i.Desired, prev.Desired) || !bytes.Equal(i.ArtifactSha256, prev.ArtifactSha256))) ||
			(bytes.Equal(i.OperationId, prev.OperationId) && !proto.Equal(i.Desired, prev.Desired)) {
			return false, errRejected
		}
	}
	results, err := p.results()
	if err != nil {
		return false, err
	}
	for _, old := range results {
		if bytes.Equal(old.OperationId, i.OperationId) {
			if !proto.Equal(old.Requested, i.Desired) {
				return false, errRejected
			}
			// Already replayed immediately after Welcome.
			return false, nil
		}
	}
	if len(results) >= maxWorkerReceipts {
		return false, errDisconnected
	}
	// Persist the high-water mark before any worker call. A subsequent API
	// must reauthorize this operation on its own live session after a crash.
	p.Latest = i
	if err := s.save(); err != nil {
		return false, err
	}
	s.rememberWorkerTarget(i.Desired.Target)
	job := workerJob{i, session, dir, s.MachineID, s.Seed}
	go func() {
		result, err := applyWorker(ctx, client, job)
		if errors.Is(err, errArtifact) {
			code := "invalid_proxy_artifact"
			if module == pb.Module_CDN {
				code = "invalid_cdn_artifact"
			} else if module == pb.Module_ROUTING {
				code = "invalid_routing_artifact"
			}
			result = &pb.Result{ReceiptId: random(16), OperationId: i.OperationId, Requested: i.Desired,
				State: pb.ResultState_FAILED, ErrorCode: code,
				ExecutedUnderEpoch: job.session.Epoch, CoordinatorEpoch: i.CoordinatorEpoch}
			err = nil
		}
		done <- workerOutcome{i.Desired.Target.Module, result, err}
	}()
	return true, nil
}
