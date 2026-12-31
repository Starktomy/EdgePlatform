package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func routerCheckpoint(t *testing.T, speaker BIRDSpeaker, revision byte) ([]byte, []byte) {
	t.Helper()
	machine := []byte("0123456789abcdef")
	plan := &artifact.RouterPlan{Intent: &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true}, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, revision}, FibMode: "none"}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	m := &artifact.Manifest{SchemaVersion: 1, MachineId: machine, Desired: &control.Version{
		Revision: uint64(revision), ContentSha256: digest[:], Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: machine}},
		Payload: &artifact.Manifest_Routing{Routing: plan}}
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Compile(plan)
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := speaker.render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw, rendered
}

func mockSpeaker(dir string) BIRDSpeaker {
	return BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: filepath.Join(dir, "bird.conf"), Socket: filepath.Join(dir, "bird.ctl"),
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}
}

func TestInterruptedRouterRecoveryUsesCommittedPlan(t *testing.T) {
	for _, tc := range []struct {
		name              string
		active, installed byte
	}{
		{"staged", 1, 1}, {"activated", 1, 2}, {"committed", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			speaker := mockSpeaker(dir)
			active, want := routerCheckpoint(t, speaker, tc.active)
			pending, _ := routerCheckpoint(t, speaker, 2)
			_, config := routerCheckpoint(t, speaker, tc.installed)
			for name, raw := range map[string][]byte{"active.bin": active, "pending.bin": pending, "bird.conf": config} {
				if err := writePrivate(filepath.Join(dir, name), raw); err != nil {
					t.Fatal(err)
				}
			}
			w, err := Open(dir, speaker, &fakeKernel{})
			if err != nil {
				t.Fatal(err)
			}
			if h := w.Status(t.Context()); h.Ready {
				t.Fatal("declared ready with unresolved journal")
			}
			run := w.speaker.Run
			w.speaker.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("offline") }
			if w.RestoreLinks() == nil || w.Status(t.Context()).Ready {
				t.Fatal("did not keep failed reconciliation pending")
			}
			w.speaker.Run = run
			if err := w.RestoreLinks(); err != nil {
				t.Fatal(err)
			}
			if h := w.Status(t.Context()); !h.Ready || h.Active.Revision != uint64(tc.active) {
				t.Fatalf("unexpected status %v", h)
			}
			if data, err := os.ReadFile(speaker.ConfigPath); err != nil || !bytes.Equal(data, want) {
				t.Fatal("wrong configuration after restart", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "pending.bin")); !os.IsNotExist(err) {
				t.Fatal("obsolete journal", err)
			}
		})
	}
}

type blockingFIB struct {
	fibKernel
	started chan struct{}
}

func (k *blockingFIB) ObserveFIBContext(ctx context.Context) (FIBObservation, error) {
	close(k.started)
	<-ctx.Done()
	return FIBObservation{}, ctx.Err()
}

func TestFIBSamplingDoesNotBlockStatusOrDrain(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	speaker := mockSpeaker(dir)
	active, rendered := routerCheckpoint(t, speaker, 1)
	if err := writePrivate(filepath.Join(dir, "active.bin"), active); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(speaker.ConfigPath, rendered); err != nil {
		t.Fatal(err)
	}
	k := &blockingFIB{started: make(chan struct{})}
	w, err := Open(dir, speaker, k)
	if err != nil {
		t.Fatal(err)
	}
	stop := w.startSampling(t.Context())
	select {
	case <-k.started:
	case <-time.After(time.Second):
		stop()
		t.Fatal("sampling not started")
	}
	done := make(chan *control.Health, 1)
	go func() { h := w.Status(t.Context()); w.Drain(); done <- h }()
	select {
	case h := <-done:
		if h.Ready || h.ReasonCode != "routing_sample_pending" {
			t.Fatalf("unexpected incomplete status %v", h)
		}
	case <-time.After(time.Second):
		stop()
		t.Fatal("sampling held the deployment lock")
	}
	stop()
	if w.health != nil {
		t.Fatal("published canceled sample")
	}
}

func TestRouterStatusPreservesSampleTimeAndCoalescesRefresh(t *testing.T) {
	w := &Worker{
		sampling: true, result: &control.Result{Active: &control.Version{Revision: 1}},
		health: &control.Health{Ready: true}, sampled: time.Now().Add(-5 * time.Second),
		refresh: make(chan struct{}, 1),
	}
	for range 2 {
		h := w.Status(t.Context())
		if !h.Ready || h.LastProbeUnixMs != w.sampled.UnixMilli() {
			t.Fatalf("lost cached sample time: %v", h)
		}
	}
	if len(w.refresh) != 1 {
		t.Fatal("did not coalesce background refresh")
	}
	<-w.refresh
	w.sampled = time.Now()
	if !w.Status(t.Context()).Ready || len(w.refresh) != 0 {
		t.Fatal("a fresh sample should be reusable")
	}
	w.health.RoutingPeers = []*control.RoutingPeerSample{{State: "active"}}
	if h := w.Status(t.Context()); !h.Ready || len(w.refresh) != 1 {
		t.Fatal("a reconnect must refresh a pre-convergence sample")
	}
	<-w.refresh
	w.sampled = time.Now().Add(-time.Minute)
	if h := w.Status(t.Context()); h.Ready || h.ReasonCode != "routing_sample_pending" || len(w.refresh) != 1 {
		t.Fatal("stale observation reported as current")
	}
	<-w.refresh
	w.sampled = time.Now().Add(time.Minute)
	if h := w.Status(t.Context()); h.Ready || h.ReasonCode != "routing_sample_pending" || len(w.refresh) != 1 {
		t.Fatal("future-skewed observation reported as current")
	}
}

func TestSampleHealthStoresDegradedOnDeadlineExceeded(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	speaker := mockSpeaker(dir)
	active, rendered := routerCheckpoint(t, speaker, 1)
	if err := writePrivate(filepath.Join(dir, "active.bin"), active); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(speaker.ConfigPath, rendered); err != nil {
		t.Fatal(err)
	}
	w, err := Open(dir, speaker, &blockingFIB{started: make(chan struct{})})
	if err != nil {
		t.Fatal(err)
	}
	w.sampling = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	h := w.sampleHealth(ctx)
	if h.Ready || h.ReasonCode != "kernel_fib_unavailable" {
		t.Fatalf("expected degraded FIB error, got %+v", h)
	}
	if w.health == nil || w.health.ReasonCode != "kernel_fib_unavailable" {
		t.Fatalf("degraded sample was not cached: %+v", w.health)
	}
}
