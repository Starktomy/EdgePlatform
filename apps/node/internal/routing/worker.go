package routing

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/protobuf/proto"
)

type Kernel interface {
	Apply(WireGuardLink) error
	Remove(string) error
}

type Worker struct {
	mu        sync.Mutex
	dir       string
	speaker   BIRDSpeaker
	kernel    Kernel
	active    []*WireGuardLink
	manifest  []byte
	peers     []*artifact.Peer
	result    *control.Result
	draining  bool
	accepting bool
}

func Open(dir string, speaker BIRDSpeaker, kernel Kernel) (*Worker, error) {
	if dir == "" || speaker.ConfigPath == "" || speaker.Binary == "" || speaker.Client == "" || speaker.Socket == "" || kernel == nil {
		return nil, errors.New("missing router worker configuration")
	}
	if err := os.MkdirAll(filepath.Join(dir, "artifacts"), 0700); err != nil {
		return nil, err
	}
	for _, path := range []string{dir, filepath.Join(dir, "artifacts")} {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			return nil, errors.New("router worker directory must be private")
		}
	}
	worker := &Worker{dir: dir, speaker: speaker, kernel: kernel, accepting: true}
	if err := worker.restore(); err != nil {
		return nil, err
	}
	return worker, nil
}

// restore commits the last fully verified local state without applying it
// again. BIRD and kernel WireGuard own the running configuration, while
// active.bin is the authority that this worker actually completed the switch.
func (w *Worker) restore() error {
	path := filepath.Join(w.dir, "active.bin")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || len(raw) == 0 || len(raw) > 4<<20 {
		return errors.New("invalid router active state")
	}
	manifest := new(artifact.Manifest)
	if proto.Unmarshal(raw, manifest) != nil || manifest.SchemaVersion != 1 || manifest.Desired == nil ||
		manifest.Desired.Target == nil || manifest.Desired.Target.Module != control.Module_ROUTING ||
		manifest.GetRouting() == nil || len(manifest.Desired.ContentSha256) != sha256.Size {
		return errors.New("invalid router active state")
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(manifest.GetRouting())
	if err != nil {
		return err
	}
	digest := sha256.Sum256(encoded)
	if !bytes.Equal(digest[:], manifest.Desired.ContentSha256) {
		return errors.New("invalid router active state")
	}
	_, links, err := Compile(manifest.GetRouting())
	if err != nil {
		return err
	}
	transition, err := os.ReadFile(filepath.Join(w.dir, "result.bin"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var saved control.Result
	if len(transition) > 0 && proto.Unmarshal(transition, &saved) == nil && saved.State == control.ResultState_VERIFIED &&
		proto.Equal(saved.Active, manifest.Desired) && proto.Equal(saved.Requested, manifest.Desired) {
		w.result = &saved
	} else {
		// active.bin is the commit point. A crash or replacement after that
		// rename may leave an absent or stale observation; reconstruct it
		// without inventing a receipt that could be sent to the stream.
		w.result = &control.Result{Requested: manifest.Desired, Active: manifest.Desired,
			State: control.ResultState_VERIFIED, EvidenceSha256: manifest.Desired.ContentSha256}
	}
	w.peers = manifest.GetRouting().Peers
	w.manifest = bytes.Clone(raw)
	w.active = make([]*WireGuardLink, len(links))
	for i := range links {
		w.active[i] = &links[i]
	}
	return nil
}

func (w *Worker) Execute(ctx context.Context, req *local.ExecuteRequest) (*control.Result, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := req.GetInstruction()
	result := &control.Result{
		ReceiptId: randomBytes(16), OperationId: i.GetOperationId(), Requested: i.GetDesired(), ExecutedUnderEpoch: req.GetSessionEpoch(),
		CoordinatorEpoch: i.GetCoordinatorEpoch(), State: control.ResultState_FAILED, Active: w.result.GetActive(),
	}
	if w.draining || !w.accepting || len(i.GetRouting().GetEnabledWireguardLinks()) > 0 && !i.GetRouting().GetBgpEnabled() {
		result.ErrorCode = "router_unavailable"
		return result, nil
	}
	now := time.Now()
	if i.GetDesired().GetTarget().GetModule() != control.Module_ROUTING || !i.FullSnapshot ||
		len(i.Desired.Target.AssignmentId) != 16 || i.Routing == nil ||
		i.ExecuteBeforeUnix <= now.Unix() || len(i.ArtifactSha256) != sha256.Size {
		result.ErrorCode = "invalid_instruction"
		return result, nil
	}
	raw, err := os.ReadFile(filepath.Join(w.dir, "artifacts", hex.EncodeToString(i.ArtifactSha256)))
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	digest := sha256.Sum256(raw)
	if !bytes.Equal(digest[:], i.ArtifactSha256) {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	manifest := new(artifact.Manifest)
	if proto.Unmarshal(raw, manifest) != nil || manifest.SchemaVersion != 1 || manifest.ExpiresAtMs <= now.UnixMilli() ||
		!bytes.Equal(manifest.MachineId, i.Desired.Target.ResourceId) || !proto.Equal(manifest.Desired, i.Desired) ||
		manifest.GetRouting() == nil || !proto.Equal(manifest.GetRouting().Intent, i.Routing) {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	plan := manifest.GetRouting()
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	contentDigest := sha256.Sum256(content)
	if !bytes.Equal(contentDigest[:], i.Desired.ContentSha256) {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	cfg, links, err := Compile(plan)
	if err != nil {
		result.ErrorCode = "invalid_plan"
		return result, nil
	}
	render, err := w.speaker.Prepare(ctx, cfg)
	if err != nil {
		result.ErrorCode = "bird_validation_failed"
		return result, nil
	}
	applied := make([]*WireGuardLink, 0, len(links))
	for i := range links {
		if err = w.kernel.Apply(links[i]); err != nil {
			for _, item := range applied {
				_ = w.kernel.Remove(item.Name)
			}
			result.ErrorCode = "wireguard_apply_failed"
			return result, nil
		}
		applied = append(applied, &links[i])
	}
	if err = w.speaker.Activate(ctx, render); err != nil {
		for _, item := range applied {
			_ = w.kernel.Remove(item.Name)
		}
		result.ErrorCode = "bird_reload_failed"
		return result, nil
	}
	committed := proto.Clone(result).(*control.Result)
	committed.State = control.ResultState_VERIFIED
	committed.Active = i.Desired
	committed.EvidenceSha256 = i.Desired.ContentSha256
	if err := writePrivate(filepath.Join(w.dir, "active.bin"), raw); err != nil {
		// Keep the process state aligned with the system if the durable commit
		// point did not advance after BIRD accepted the candidate.
		_ = w.restoreApplied(ctx)
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	encodedResult, err := proto.MarshalOptions{Deterministic: true}.Marshal(committed)
	if err == nil {
		// The active plan is already durable. Failure to record an observation
		// cannot invalidate it; restore will reconstruct an equivalent state.
		_ = writePrivate(filepath.Join(w.dir, "result.bin"), encodedResult)
	}
	w.active = applied
	w.peers = manifest.GetRouting().Peers
	w.manifest = bytes.Clone(raw)
	w.result = committed
	return w.result, nil
}

// restoreApplied attempts to put the prior committed plan back after a local
// durability failure. The caller has not published the new result, so a
// successful restore keeps its prior receipt intact.
func (w *Worker) restoreApplied(ctx context.Context) error {
	if len(w.manifest) == 0 {
		return nil
	}
	manifest := new(artifact.Manifest)
	if proto.Unmarshal(w.manifest, manifest) != nil || manifest.GetRouting() == nil {
		return errors.New("invalid previous router state")
	}
	cfg, links, err := Compile(manifest.GetRouting())
	if err != nil {
		return err
	}
	render, err := w.speaker.Prepare(ctx, cfg)
	if err != nil || w.speaker.Activate(ctx, render) != nil {
		return errors.New("router rollback failed")
	}
	for _, old := range w.active {
		_ = w.kernel.Remove(old.Name)
	}
	for i := range links {
		if w.kernel.Apply(links[i]) != nil {
			return errors.New("router rollback failed")
		}
	}
	restored := make([]*WireGuardLink, len(links))
	for i := range links {
		restored[i] = &links[i]
	}
	w.active = restored
	return nil
}

func (w *Worker) Status(ctx context.Context) *control.Health {
	w.mu.Lock()
	defer w.mu.Unlock()
	ready := w.result != nil && w.result.State == control.ResultState_VERIFIED && !w.draining
	h := &control.Health{Active: w.result.GetActive(), Ready: ready}
	if ready {
		if w.speaker.Status(ctx) != nil {
			h.Ready = false
			h.ReasonCode = "bird_unavailable"
		} else if len(w.peers) > 0 {
			samples, err := w.speaker.observe(ctx, w.peers)
			if err != nil {
				h.Ready = false
				h.ReasonCode = "bird_protocols_unavailable"
			} else {
				h.RoutingPeers = samples
			}
		}
	}
	return h
}

func (w *Worker) Drain() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.draining, w.accepting = true, false
}

func randomBytes(n int) []byte {
	buffer := make([]byte, n)
	_, _ = rand.Read(buffer)
	return buffer
}
