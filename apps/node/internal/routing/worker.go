package routing

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"
)

type Kernel interface {
	Apply(WireGuardLink) error
	Remove(string) error
}

type FIBObservation struct {
	KernelRoutes    uint64
	MultipathRoutes uint64
}

type FIBObserver interface {
	ObserveFIB() (FIBObservation, error)
}

type Worker struct {
	accessKey      wgtypes.Key
	plan           *artifact.RouterPlan
	mu             sync.Mutex
	dir            string
	speaker        BIRDSpeaker
	kernel         Kernel
	active         []*WireGuardLink
	peers          []*artifact.Peer
	result         *control.Result
	degraded       bool
	draining       bool
	accepting      bool
	expectedConfig [32]byte
	pending        *artifact.RouterPlan
	unavailable    map[string]bool
	sampling       bool
	sampled        time.Time
	health         *control.Health
	refresh        chan struct{}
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
	key, err := accessKey(dir)
	if err != nil {
		return nil, err
	}
	worker := &Worker{dir: dir, accessKey: key, speaker: speaker, kernel: kernel, accepting: true, refresh: make(chan struct{}, 1)}
	if err := worker.restore(); err != nil {
		return nil, err
	}
	if err := worker.restoreJournal(); err != nil {
		return nil, err
	}
	return worker, nil
}

// restore commits the last fully verified local state without applying it
// again. BIRD and kernel WireGuard own the running configuration, while
// active.bin is the authority that this worker actually completed the switch.
func (w *Worker) restore() error {
	path := filepath.Join(w.dir, "active.bin")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 4<<20 {
		return errors.New("invalid router active state")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
		return errors.New("invalid router active state")
	}
	manifest := new(artifact.Manifest)
	if proto.Unmarshal(raw, manifest) != nil || manifest.SchemaVersion != 1 || manifest.Desired == nil ||
		manifest.Desired.Target == nil || manifest.Desired.Target.Module != control.Module_ROUTING ||
		manifest.Desired.Revision == 0 || len(manifest.MachineId) != 16 || !bytes.Equal(manifest.Desired.Target.ResourceId, manifest.MachineId) ||
		len(manifest.Desired.Target.AssignmentId) != 16 || manifest.GetRouting() == nil || len(manifest.Desired.ContentSha256) != sha256.Size {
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
	cfg, links, err := w.compile(manifest.GetRouting(), manifest.MachineId)
	if err != nil {
		return err
	}
	w.plan = manifest.GetRouting()
	expected, err := w.speaker.render(restrictExpired(cfg, w.plan))
	if err != nil {
		return err
	}
	w.expectedConfig = sha256.Sum256(expected)
	w.degraded = len(links) > 0 || len(w.plan.HostAddresses) > 0 || !kernelOnly(w.plan) && !matchesConfiguration(w.speaker.ConfigPath, w.expectedConfig)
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
	w.active = make([]*WireGuardLink, len(links))
	for i := range links {
		w.active[i] = &links[i]
	}
	return nil
}

// RestoreLinks reinstates kernel state lost on a host reboot. Only committed
// links may be restored. KernelWireGuard refuses to replace foreign devices.
func (w *Worker) RestoreLinks() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return w.reconcileLocked(ctx)
}

// stageLinks journals only changed devices. Undo in reverse binding order so
// a failed BIRD reload does not reset unrelated peer sessions or steal ports.
func stageLinks(k Kernel, active, desired []*WireGuardLink) (func() error, string) {
	current := make(map[string]*WireGuardLink, len(active))
	occupied := make(map[int]string, len(active))
	wanted := make(map[string]bool, len(desired))
	for _, l := range desired {
		wanted[l.Name] = true
	}
	var undo []func() error
	rollback := func() error {
		var err error
		for i := len(undo) - 1; i >= 0; i-- {
			err = errors.Join(err, undo[i]())
		}
		return err
	}
	for _, l := range active {
		if !wanted[l.Name] {
			undo = append(undo, func() error { return k.Apply(*l) })
			if err := k.Remove(l.Name); err != nil {
				return rollback, "wireguard_remove_failed"
			}
			continue
		}
		current[l.Name] = l
		occupied[l.ListenPort] = l.Name
	}
	apply := func(next *WireGuardLink) error {
		old := current[next.Name]
		// Apply may partially mutate the kernel even when it returns an error.
		if old == nil {
			undo = append(undo, func() error { return k.Remove(next.Name) })
		} else {
			undo = append(undo, func() error { return k.Apply(*old) })
			delete(occupied, old.ListenPort)
		}
		if err := k.Apply(*next); err != nil {
			return err
		}
		current[next.Name] = next
		if next.ListenPort != 0 {
			occupied[next.ListenPort] = next.Name
		}
		return nil
	}
	pending := make([]*WireGuardLink, 0, len(desired))
	for _, l := range desired {
		if !reflect.DeepEqual(current[l.Name], l) {
			pending = append(pending, l)
		}
	}
	for len(pending) > 0 {
		blocked := pending[:0]
		for _, l := range pending {
			if owner := occupied[l.ListenPort]; owner != "" && owner != l.Name {
				blocked = append(blocked, l)
				continue
			}
			if err := apply(l); err != nil {
				return rollback, "wireguard_apply_failed"
			}
		}
		if len(blocked) == len(pending) {
			// Only a cycle in the port assignment graph needs a temporary port.
			old := current[occupied[blocked[0].ListenPort]]
			tmp := *old
			tmp.ListenPort = 0
			if err := apply(&tmp); err != nil {
				return rollback, "wireguard_apply_failed"
			}
		}
		pending = blocked
	}
	return rollback, ""
}

func (w *Worker) Execute(ctx context.Context, req *local.ExecuteRequest) (*control.Result, error) {
	sampleAfter := false
	defer func() {
		if sampleAfter {
			w.requestSample()
		}
	}()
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
		len(i.Desired.Target.AssignmentId) != 16 || i.Desired.Revision == 0 || len(i.Desired.Target.ResourceId) != 16 || i.Routing == nil ||
		i.ExecuteBeforeUnix <= now.Unix() || len(i.ArtifactSha256) != sha256.Size {
		result.ErrorCode = "invalid_instruction"
		return result, nil
	}
	artifactPath := filepath.Join(w.dir, "artifacts", hex.EncodeToString(i.ArtifactSha256))
	afd, err := unix.Open(artifactPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		result.ErrorCode = "invalid_artifact"
		return result, nil
	}
	af := os.NewFile(uintptr(afd), artifactPath)
	info, statErr := af.Stat()
	var raw []byte
	if statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Size() > 0 && info.Size() <= 4<<20 {
		raw, err = io.ReadAll(io.LimitReader(af, (4<<20)+1))
	} else {
		err = errors.New("unsafe artifact")
	}
	_ = af.Close()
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
	if active := w.result.GetActive(); active != nil && (!proto.Equal(active.Target, i.Desired.Target) ||
		i.Desired.Revision < active.Revision || (i.Desired.Revision == active.Revision && !proto.Equal(active, i.Desired))) {
		result.ErrorCode = "stale_revision"
		return result, nil
	}
	cfg, links, err := w.compile(plan, manifest.MachineId)
	if err != nil {
		result.ErrorCode = "invalid_plan"
		return result, nil
	}
	if hostManaged(w.plan) && !hostManaged(plan) {
		result.ErrorCode = "explicit_host_plan_required"
		return result, nil
	}
	useBird := !kernelOnly(plan) || w.plan != nil && !kernelOnly(w.plan)
	var render []byte
	if useBird {
		render, err = w.speaker.Prepare(ctx, cfg)
	}
	if err != nil {
		result.ErrorCode = "bird_validation_failed"
		return result, nil
	}
	applied := make([]*WireGuardLink, len(links))
	for i := range links {
		applied[i] = &links[i]
	}
	if w.pending != nil || w.degraded {
		if err := w.reconcileLocked(ctx); err != nil {
			result.ErrorCode = "router_recovery_failed"
			return result, nil
		}
	}
	var previous []byte
	var readErr error
	if useBird {
		previous, readErr = os.ReadFile(w.speaker.ConfigPath)
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		result.ErrorCode = "bird_read_failed"
		return result, nil
	}
	if ctx.Err() != nil || i.ExecuteBeforeUnix <= time.Now().Unix() || manifest.ExpiresAtMs <= time.Now().UnixMilli() {
		result.ErrorCode = "expired"
		return result, nil
	}
	if err := writePrivate(filepath.Join(w.dir, "pending.bin"), raw); err != nil {
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	w.pending = plan
	w.health = nil
	sampleAfter = true
	rollbackLinks, linkFailure := stageLinks(w.kernel, w.active, applied)
	hosts := transition(w.kernel, w.plan, plan)
	fail := func(code string, restoreBird bool) (*control.Result, error) {
		result.ErrorCode = code
		rollbackErr := errors.Join(rollbackLinks(), hosts.restoreBindings())
		if restoreBird && useBird {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if len(previous) == 0 {
				previous, _ = Render(Config{RouterID: cfg.RouterID, LocalASN: cfg.LocalASN, FibMode: "none"})
			}
			rollbackErr = errors.Join(rollbackErr, w.speaker.Activate(recovery, previous))
		}
		// Never drop an address still covered by a failed BIRD rollback.
		if rollbackErr == nil {
			rollbackErr = hosts.discardAdded()
		}
		if rollbackErr == nil {
			rollbackErr = w.finishJournal()
		}
		if rollbackErr != nil {
			result.ErrorCode = "router_rollback_failed"
			w.degraded = true
		}
		return result, nil
	}
	if linkFailure != "" {
		return fail(linkFailure, false)
	}
	if err = hosts.stage(ctx, false); err != nil {
		return fail("host_preflight_failed", false)
	}
	if useBird {
		if err = w.speaker.Activate(ctx, render); err != nil {
			return fail("bird_reload_failed", true)
		}
		if w.speaker.Status(ctx) != nil {
			return fail("bird_status_failed", true)
		}
		_, expectedFIB, observeErr := w.speaker.observeWithKernel(ctx, plan.Peers)
		if observeErr != nil {
			return fail("bird_protocols_failed", true)
		}
		if _, err = w.verifyFIB(ctx, expectedFIB, plan.Peers); err != nil {
			return fail("kernel_fib_mismatch", true)
		}
	}
	if ctx.Err() != nil || i.ExecuteBeforeUnix <= time.Now().Unix() || expiredHosts(plan) {
		return fail("expired", true)
	}
	if err = hosts.retire(); err != nil {
		return fail("host_release_failed", true)
	}
	committed := proto.Clone(result).(*control.Result)
	committed.State = control.ResultState_VERIFIED
	committed.Active = i.Desired
	committed.EvidenceSha256 = i.Desired.ContentSha256
	if err := writePrivate(filepath.Join(w.dir, "active.bin"), raw); err != nil {
		// A failed directory fsync after rename leaves the commit uncertain.
		// Keep the journal until a subsequent reconciliation syncs it.
		// Never offer a successful receipt before that point.
		if installed, readErr := os.ReadFile(filepath.Join(w.dir, "active.bin")); readErr == nil && bytes.Equal(installed, raw) {
			w.degraded = true
			w.unavailable = nil
			w.expectedConfig = sha256.Sum256(render)
			w.active, w.peers, w.plan = applied, plan.Peers, plan
			w.result = &control.Result{Requested: i.Desired, Active: i.Desired, State: control.ResultState_VERIFIED, EvidenceSha256: i.Desired.ContentSha256}
			return nil, err
		}
		return fail("persist_failed", true)
	}
	encodedResult, err := proto.MarshalOptions{Deterministic: true}.Marshal(committed)
	if err == nil {
		// The active plan is already durable. Failure to record an observation
		// cannot invalidate it; restore will reconstruct an equivalent state.
		_ = writePrivate(filepath.Join(w.dir, "result.bin"), encodedResult)
	}
	w.unavailable = nil
	w.expectedConfig = sha256.Sum256(render)
	w.degraded = w.finishJournal() != nil
	w.active = applied
	w.peers = manifest.GetRouting().Peers
	w.plan = plan
	w.result = committed
	return w.result, nil
}

func (w *Worker) verifyFIB(ctx context.Context, expected uint64, peers []*artifact.Peer) (FIBObservation, error) {
	observer, ok := w.kernel.(FIBObserver)
	if !ok {
		return FIBObservation{}, nil
	}
	var last FIBObservation
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		if attempt > 0 {
			if _, refreshed, err := w.speaker.observeWithKernel(ctx, peers); err == nil {
				expected = refreshed
			}
		}
		last, lastErr = observeFIB(ctx, observer)
		if lastErr == nil && last.KernelRoutes == expected {
			return last, nil
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return last, lastErr
	}
	return last, errors.New("kernel FIB count differs from BIRD export count")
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
