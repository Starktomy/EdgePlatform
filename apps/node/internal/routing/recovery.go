package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func matchesConfiguration(path string, digest [32]byte) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return false
	}
	data, err := os.ReadFile(path)
	return err == nil && sha256.Sum256(data) == digest
}

// pending.bin is the candidate manifest, including its target and content
// digest. active.bin is the commit point for both links and daemon config.
func (w *Worker) restoreJournal() error {
	path := filepath.Join(w.dir, "pending.bin")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() <= 0 || info.Size() > 4<<20 {
		return errors.New("invalid router journal")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	m := new(artifact.Manifest)
	if proto.Unmarshal(raw, m) != nil || m.SchemaVersion != 1 || m.GetRouting() == nil ||
		m.GetDesired().GetTarget().GetModule() != control.Module_ROUTING ||
		m.Desired.Revision == 0 || len(m.MachineId) != 16 || !bytes.Equal(m.MachineId, m.Desired.Target.ResourceId) || len(m.Desired.Target.AssignmentId) != 16 ||
		w.result != nil && !proto.Equal(w.result.GetActive().GetTarget(), m.Desired.Target) {
		return errors.New("invalid routing journal target")
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.GetRouting())
	digest := sha256.Sum256(b)
	if err != nil || !bytes.Equal(digest[:], m.Desired.ContentSha256) {
		return errors.New("invalid routing journal digest")
	}
	if _, _, err = w.compile(m.GetRouting(), m.MachineId); err != nil {
		return err
	}
	w.pending = m.GetRouting()
	w.degraded = true
	return nil
}

func (w *Worker) finishJournal() error {
	if err := os.Remove(filepath.Join(w.dir, "pending.bin")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDirectory(w.dir); err != nil {
		return err
	}
	w.pending = nil
	return nil
}

func (w *Worker) reconcileLocked(ctx context.Context) error {
	// Restore only owned interfaces. Removing the interrupted set first
	// resolves partial swaps of listening ports after a crash.
	if w.result != nil || w.pending != nil {
		w.degraded = true
	}
	var fallback []byte
	if w.pending != nil {
		cfg, links, err := w.compile(w.pending, w.result.GetActive().GetTarget().GetResourceId())
		if err != nil {
			return err
		}
		activeByName := make(map[string]*WireGuardLink, len(w.active))
		for _, link := range w.active {
			activeByName[link.Name] = link
		}
		for _, link := range links {
			if cur := activeByName[link.Name]; cur == nil || !reflect.DeepEqual(*cur, link) {
				if err = w.kernel.Remove(link.Name); err != nil {
					return err
				}
			}
		}
		fallback, err = Render(Config{RouterID: cfg.RouterID, LocalASN: cfg.LocalASN, FibMode: "none"})
		if err != nil {
			return err
		}
	}
	for _, link := range w.active {
		if err := w.kernel.Apply(*link); err != nil {
			return err
		}
	}
	if w.result == nil && w.pending == nil {
		return nil
	}
	hosts := transition(w.kernel, w.pending, w.plan)
	if err := hosts.stage(ctx, true); err != nil {
		return err
	}
	useBird := w.plan != nil && !kernelOnly(w.plan) || w.pending != nil && !kernelOnly(w.pending)
	if useBird {
		rendered := fallback
		if w.result != nil {
			raw, err := os.ReadFile(filepath.Join(w.dir, "active.bin"))
			if err != nil {
				return err
			}
			m := new(artifact.Manifest)
			if proto.Unmarshal(raw, m) != nil || !proto.Equal(m.Desired, w.result.Active) {
				return errors.New("committed routing state changed")
			}
			cfg, _, err := w.compile(m.GetRouting(), m.MachineId)
			if err != nil {
				return err
			}
			rendered, err = w.speaker.Prepare(ctx, restrictExports(cfg, w.plan, hosts.unavailable))
			if err != nil {
				return err
			}
			if !kernelOnly(w.plan) && !expiredHosts(w.plan) && len(w.unavailable)+len(hosts.unavailable) == 0 && sha256.Sum256(rendered) != w.expectedConfig {
				return errors.New("routing configuration changed during recovery")
			}
		}
		if !matchesConfiguration(w.speaker.ConfigPath, sha256.Sum256(rendered)) || w.speaker.Status(ctx) != nil {
			if err := w.speaker.Activate(ctx, rendered); err != nil {
				return err
			}
			if err := w.speaker.Status(ctx); err != nil {
				return err
			}
		}
		_, expected, err := w.speaker.observeWithKernel(ctx, w.peers)
		if err != nil {
			return err
		}
		if _, err = w.verifyFIB(ctx, expected, w.peers); err != nil {
			return err
		}
		w.expectedConfig = sha256.Sum256(rendered)
		w.unavailable = hosts.unavailable
	}
	if err := hosts.retire(); err != nil {
		return err
	}
	if w.pending != nil {
		if err := w.finishJournal(); err != nil {
			return err
		}
	}
	w.degraded = false
	w.health = nil
	w.requestSample()
	return nil
}

func observeFIB(ctx context.Context, observer FIBObserver) (FIBObservation, error) {
	if ctx.Err() != nil {
		return FIBObservation{}, ctx.Err()
	}
	if cancellable, ok := observer.(interface {
		ObserveFIBContext(context.Context) (FIBObservation, error)
	}); ok {
		return cancellable.ObserveFIBContext(ctx)
	}
	return observer.ObserveFIB()
}

func (w *Worker) requestSample() {
	select {
	case w.refresh <- struct{}{}:
	default:
	}
}

func (w *Worker) startSampling(parent context.Context) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	w.mu.Lock()
	w.sampling = true
	w.mu.Unlock()
	go func() {
		defer close(done)
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for ctx.Err() == nil {
			sample, stop := context.WithTimeout(ctx, 10*time.Second)
			if w.mu.TryLock() {
				if !w.draining && !w.degraded && w.revokeExpired(sample) != nil {
					w.degraded = true
				}
				if w.degraded && !w.draining {
					_ = w.reconcileLocked(sample)
				}
				w.mu.Unlock()
			}
			h := w.sampleHealth(sample)
			stop()
			interval := 15 * time.Second
			if h.ReasonCode == "routing_transition" {
				// A deployment may have held the lock when its wakeup arrived.
				interval = time.Second
			}
			timer.Reset(interval)
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			case <-w.refresh:
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (w *Worker) Status(ctx context.Context) *control.Health {
	if !w.mu.TryLock() {
		return &control.Health{ReasonCode: "routing_transition"}
	}
	if !w.sampling {
		w.mu.Unlock()
		return w.sampleHealth(ctx)
	}
	active := w.result.GetActive()
	if w.degraded || w.draining || w.result == nil {
		w.mu.Unlock()
		return &control.Health{Active: active, ReasonCode: "routing_unavailable"}
	}
	age := time.Since(w.sampled)
	if w.health == nil || age < 0 || age > 30*time.Second {
		w.mu.Unlock()
		w.requestSample()
		return &control.Health{Active: active, ReasonCode: "routing_sample_pending"}
	}
	h := proto.Clone(w.health).(*control.Health)
	h.LastProbeUnixMs = w.sampled.UnixMilli()
	w.mu.Unlock()
	// A reconnect can read an observation made before BGP converged. Request
	// a fresh sample for the next probe without waiting for kernel enumeration.
	refresh := age >= 2*time.Second || !h.Ready
	for _, peer := range h.RoutingPeers {
		if peer.State != "established" {
			refresh = true
			break
		}
	}
	if refresh {
		w.requestSample()
	}
	return h
}

// Never hold the deployment lock during BIRD queries or kernel enumeration.
// A sample from a previous version cannot be published for its successor.
func (w *Worker) sampleHealth(ctx context.Context) *control.Health {
	if !w.mu.TryLock() {
		return &control.Health{ReasonCode: "routing_transition"}
	}
	result, peers, expected, plan := w.result, w.peers, w.expectedConfig, w.plan
	ready := result != nil && result.State == control.ResultState_VERIFIED && !w.draining && !w.degraded
	w.mu.Unlock()
	h := &control.Health{Active: result.GetActive(), Ready: ready}
	if !ready {
		h.ReasonCode = "routing_unavailable"
		return h
	}
	if err := checkHosts(ctx, w.kernel, plan); err != nil {
		h.ReasonCode = "host_network_unavailable"
	} else if kernelOnly(plan) {
		// An attachment-only machine does not require a BIRD installation.
	} else if !matchesConfiguration(w.speaker.ConfigPath, expected) {
		h.ReasonCode = "bird_config_mismatch"
	} else if w.speaker.Status(ctx) != nil {
		h.ReasonCode = "bird_unavailable"
	} else if samples, exported, err := w.speaker.observeWithKernel(ctx, peers); err != nil {
		h.ReasonCode = "bird_protocols_unavailable"
	} else {
		h.BirdFibCount = exported
		h.RoutingPeers = samples
		if observer, ok := w.kernel.(FIBObserver); ok {
			fib, err := observeFIB(ctx, observer)
			if err != nil {
				h.ReasonCode = "kernel_fib_unavailable"
			} else {
				h.KernelFibCount = fib.KernelRoutes
				h.MultipathRouteCount = fib.MultipathRoutes
				if fib.KernelRoutes != exported {
					h.ReasonCode = "kernel_fib_mismatch"
				}
			}
		}
	}
	if h.ReasonCode == "" && w.speaker.checkExports(ctx, plan, h.RoutingPeers) != nil {
		h.ReasonCode = "host_export_pending"
	}
	h.Ready = h.ReasonCode == ""
	if !w.mu.TryLock() {
		return &control.Health{ReasonCode: "routing_transition"}
	}
	defer w.mu.Unlock()
	if (ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded)) || result != w.result || w.degraded || w.draining {
		return &control.Health{Active: w.result.GetActive(), ReasonCode: "routing_transition"}
	}
	if w.sampling {
		w.health = h
		w.sampled = time.Now()
	}
	return h
}
