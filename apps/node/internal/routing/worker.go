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
	return &Worker{dir: dir, speaker: speaker, kernel: kernel, accepting: true}, nil
}

func (w *Worker) Execute(ctx context.Context, req *local.ExecuteRequest) (*control.Result, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	i := req.GetInstruction()
	result := &control.Result{
		ReceiptId: randomBytes(16), Requested: i.GetDesired(), ExecutedUnderEpoch: req.GetSessionEpoch(),
		CoordinatorEpoch: i.GetCoordinatorEpoch(), State: control.ResultState_FAILED, Active: w.result.GetActive(),
	}
	if w.draining || !w.accepting || len(i.GetRouting().GetEnabledWireguardLinks()) > 0 && !i.GetRouting().GetBgpEnabled() {
		result.ErrorCode = "router_unavailable"
		return result, nil
	}
	if i.GetDesired().GetTarget().GetModule() != control.Module_ROUTING || !i.FullSnapshot ||
		!bytes.Equal(i.Desired.Target.ResourceId, i.Desired.Target.AssignmentId) || i.Routing == nil {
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
	if proto.Unmarshal(raw, manifest) != nil || manifest.SchemaVersion != 1 ||
		!bytes.Equal(manifest.MachineId, i.Desired.Target.ResourceId) || !proto.Equal(manifest.Desired, i.Desired) ||
		manifest.GetRouting() == nil || !proto.Equal(manifest.GetRouting().Intent, i.Routing) {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	plan := manifest.GetRouting()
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
	w.active = applied
	w.result = proto.Clone(result).(*control.Result)
	w.result.State = control.ResultState_VERIFIED
	w.result.Active = i.Desired
	w.result.EvidenceSha256 = i.Desired.ContentSha256
	if err = os.WriteFile(filepath.Join(w.dir, "active.bin"), raw, 0600); err != nil {
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	return w.result, nil
}

func (w *Worker) Status(context.Context) *control.Health {
	w.mu.Lock()
	defer w.mu.Unlock()
	return &control.Health{Active: w.result.GetActive(), Ready: w.result != nil && w.result.State == control.ResultState_VERIFIED && !w.draining}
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
