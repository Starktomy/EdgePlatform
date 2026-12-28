package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

// Keep control state bounded even if an API never acknowledges results.
// Serialized protobufs retain the exact receipt, evidence and execution epoch.
const (
	maxProxyReceipts = 2
	maxResult        = (256 << 10) - 256
)

type proxyState struct {
	Latest *pb.Instruction
	Outbox [][]byte `json:",omitempty"`
}

type proxyJob struct {
	instruction   *pb.Instruction
	session       *pb.Session
	dir           string
	machine, seed []byte
}
type proxyOutcome struct {
	result *pb.Result
	err    error
}

func validCommand(i *pb.Instruction, machine []byte) bool {
	if i == nil {
		return false
	}
	v := i.GetDesired()
	t := v.GetTarget()
	return len(machine) == 16 && t.GetModule() == pb.Module_PROXY &&
		bytes.Equal(t.ResourceId, machine) && bytes.Equal(t.AssignmentId, machine) &&
		i.Phase == pb.Phase_APPLY && i.Routing == nil && i.FullSnapshot && i.BaseRevision == 0 &&
		i.CoordinatorEpoch != 0 && v.Revision != 0 && len(v.ContentSha256) == sha256.Size &&
		len(i.ArtifactSha256) == sha256.Size && len(i.ArtifactId) == 16 &&
		len(i.JobId) == 16 && len(i.OperationId) == 16 && i.ExecuteBeforeUnix > 0 &&
		len(i.ProtoReflect().GetUnknown()) == 0 && len(v.ProtoReflect().GetUnknown()) == 0 && len(t.ProtoReflect().GetUnknown()) == 0
}

func validProxyResult(r *pb.Result, i *pb.Instruction, epoch uint64) bool {
	if i == nil || r == nil || len(r.ReceiptId) != 16 || !bytes.Equal(r.OperationId, i.OperationId) ||
		!proto.Equal(r.Requested, i.Desired) || len(r.BackboneKeys) > 0 ||
		r.ExecutedUnderEpoch != epoch || r.CoordinatorEpoch != i.CoordinatorEpoch {
		return false
	}
	switch r.State {
	case pb.ResultState_VERIFIED:
		return r.ErrorCode == "" && proto.Equal(r.Active, i.Desired) &&
			(len(r.EvidenceSha256) == 0 || bytes.Equal(r.EvidenceSha256, i.Desired.ContentSha256)) &&
			(r.Access == nil || r.Access.AccessRevision == i.Desired.Revision && bytes.Equal(r.Access.ActiveDigest, i.Desired.ContentSha256))
	case pb.ResultState_FAILED:
		return r.ErrorCode != "" && (r.Active == nil || proto.Equal(r.Active.Target, i.Desired.Target))
	}
	return false
}

func (p *proxyState) results() ([]*pb.Result, error) {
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

func (p *proxyState) valid(id []byte, epoch uint64) bool {
	if !validCommand(p.Latest, id) || len(p.Outbox) > maxProxyReceipts {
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

func (s *store) proxyAck(id []byte) (bool, error) {
	if s.Proxy == nil {
		return false, nil
	}
	results, err := s.Proxy.results()
	if err != nil {
		return false, err
	}
	for n, r := range results {
		if bytes.Equal(r.ReceiptId, id) {
			s.Proxy.Outbox = slices.Delete(s.Proxy.Outbox, n, n+1)
			return true, s.save()
		}
	}
	return false, nil
}

func (s *store) queueProxyResult(r *pb.Result) error {
	if !validProxyResult(r, s.Proxy.Latest, s.Epoch) || len(s.Proxy.Outbox) >= maxProxyReceipts {
		return errFrame
	}
	for _, probe := range s.Receipts {
		if bytes.Equal(probe.ID, r.ReceiptId) {
			return errFrame
		}
	}
	results, err := s.Proxy.results()
	if err != nil {
		return err
	}
	for _, old := range results {
		if bytes.Equal(old.ReceiptId, r.ReceiptId) {
			return errFrame
		}
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil || len(raw) > maxResult {
		return errFrame
	}
	s.Proxy.Outbox = append(s.Proxy.Outbox, raw)
	return s.save()
}

func (s *store) startProxy(ctx context.Context, client pb.MachineControlClient, session *pb.Session, i *pb.Instruction) (<-chan proxyOutcome, error) {
	if s.proxyDir == "" || !validCommand(i, s.MachineID) || i.ExecuteBeforeUnix <= time.Now().Unix() {
		return nil, errRejected
	}
	if s.Proxy == nil {
		s.Proxy = new(proxyState)
	}
	if prev := s.Proxy.Latest; prev != nil {
		if i.Desired.Revision < prev.Desired.Revision ||
			(i.Desired.Revision == prev.Desired.Revision && (!proto.Equal(i.Desired, prev.Desired) || !bytes.Equal(i.ArtifactSha256, prev.ArtifactSha256))) ||
			(bytes.Equal(i.OperationId, prev.OperationId) && !proto.Equal(i.Desired, prev.Desired)) {
			return nil, errRejected
		}
	}
	results, err := s.Proxy.results()
	if err != nil {
		return nil, err
	}
	for _, old := range results {
		if bytes.Equal(old.OperationId, i.OperationId) {
			if !proto.Equal(old.Requested, i.Desired) {
				return nil, errRejected
			}
			// Already replayed immediately after Welcome.
			return nil, nil
		}
	}
	if len(results) >= maxProxyReceipts {
		return nil, errDisconnected
	}
	// Persist the high-water mark before any worker call. A subsequent API
	// must reauthorize this operation on its own live session after a crash.
	s.Proxy.Latest = i
	if err := s.save(); err != nil {
		return nil, err
	}
	job := proxyJob{i, session, s.proxyDir, s.MachineID, s.Seed}
	done := make(chan proxyOutcome, 1)
	go func() {
		result, err := applyProxy(ctx, client, job)
		if errors.Is(err, errArtifact) {
			result = &pb.Result{ReceiptId: random(16), OperationId: i.OperationId, Requested: i.Desired,
				State: pb.ResultState_FAILED, ErrorCode: "invalid_proxy_artifact",
				ExecutedUnderEpoch: job.session.Epoch, CoordinatorEpoch: i.CoordinatorEpoch}
			err = nil
		}
		done <- proxyOutcome{result, err}
	}()
	return done, nil
}
