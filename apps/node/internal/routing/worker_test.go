package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/protobuf/proto"
)

type fakeKernel struct{ links []string }

func (k *fakeKernel) Apply(link WireGuardLink) error {
	k.links = append(k.links, link.Name)
	return nil
}
func (k *fakeKernel) Remove(name string) error { k.links = nil; return nil }

type fibKernel struct {
	fakeKernel
	observation FIBObservation
}

func (k *fibKernel) ObserveFIB() (FIBObservation, error) { return k.observation, nil }

func TestWorkerAppliesValidatedRouterPlan(t *testing.T) {
	dir, config := t.TempDir(), filepath.Join(t.TempDir(), "bird.conf")
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	worker, err := Open(dir, BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: config, Socket: dir + "/bird.ctl",
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}, &fakeKernel{})
	if err != nil {
		t.Fatal(err)
	}
	machine := []byte("0123456789abcdef")
	intent := &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true}
	plan := &artifact.RouterPlan{Intent: intent, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "none"}
	planBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	content := sha256.Sum256(planBytes)
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: machine}, Revision: 1, ContentSha256: content[:]}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{MachineId: machine, Desired: desired, SchemaVersion: 1,
		ExpiresAtMs: 4_000_000_000_000, Payload: &artifact.Manifest_Routing{Routing: plan}})
	if err != nil {
		t.Fatal(err)
	}
	artifactID := sha256.Sum256(manifest)
	if err = os.WriteFile(filepath.Join(dir, "artifacts", hex.EncodeToString(artifactID[:])), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	req := &local.ExecuteRequest{SchemaVersion: 1, SessionEpoch: 1, LocalHandle: artifactID[:], Instruction: &control.Instruction{
		Desired: desired, FullSnapshot: true, Routing: intent, ArtifactSha256: artifactID[:],
		ExecuteBeforeUnix: 4_000_000_000,
	}}
	result, err := worker.Execute(context.Background(), req)
	if err != nil || result.State != control.ResultState_VERIFIED || result.Active.Revision != 1 {
		t.Fatalf("result = %+v, %v", result, err)
	}
	if health := worker.Status(context.Background()); !health.Ready {
		t.Fatalf("health = %+v", health)
	}

	restartedKernel := new(fakeKernel)
	restarted, err := Open(dir, BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: config, Socket: dir + "/bird.ctl",
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}, restartedKernel)
	if err != nil {
		t.Fatal(err)
	}
	status := restarted.Status(context.Background())
	if !status.Ready || status.Active.Revision != 1 || len(restartedKernel.links) != 0 {
		t.Fatalf("restored health = %+v, kernel = %+v", status, restartedKernel)
	}
}

func TestWorkerReconcilesKernelFIBAndMultipathRoutes(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	kernel := &fibKernel{observation: FIBObservation{KernelRoutes: 7, MultipathRoutes: 2}}
	speaker := BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: filepath.Join(dir, "bird.conf"), Socket: dir + "/bird.ctl",
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "birdc" && len(args) > 0 && args[len(args)-1] == "show protocols all" {
				return []byte("edge_kernel4   Kernel\n  Routes: 0 imported, 7 exported, 0 preferred,\nedge_kernel6   Kernel\n  Routes: 0 imported, 0 exported, 0 preferred,\n"), nil
			}
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}
	worker, err := Open(dir, speaker, kernel)
	if err != nil {
		t.Fatal(err)
	}
	machine := randomBytes(16)
	intent := &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true}
	plan := &artifact.RouterPlan{Intent: intent, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "full", Ecmp: true, EcmpMaxPaths: 8}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: machine}, Revision: 1, ContentSha256: sum[:]}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{MachineId: machine, Desired: desired,
		SchemaVersion: 1, ExpiresAtMs: 4_000_000_000_000, Payload: &artifact.Manifest_Routing{Routing: plan}})
	if err != nil {
		t.Fatal(err)
	}
	manifestSum := sha256.Sum256(manifest)
	if err = os.WriteFile(filepath.Join(dir, "artifacts", hex.EncodeToString(manifestSum[:])), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := worker.Execute(t.Context(), &local.ExecuteRequest{SchemaVersion: 1, SessionEpoch: 1, LocalHandle: manifestSum[:],
		Instruction: &control.Instruction{Desired: desired, FullSnapshot: true, Routing: intent, ArtifactSha256: manifestSum[:],
			ExecuteBeforeUnix: 4_000_000_000, OperationId: randomBytes(16)}})
	if err != nil || result.State != control.ResultState_VERIFIED {
		t.Fatalf("execute = %+v, %v", result, err)
	}
	health := worker.Status(t.Context())
	if !health.Ready || health.KernelFibCount != 7 || health.MultipathRouteCount != 2 {
		t.Fatalf("health = %+v", health)
	}
	kernel.observation.KernelRoutes = 6
	health = worker.Status(t.Context())
	if health.Ready || health.ReasonCode != "kernel_fib_mismatch" || health.KernelFibCount != 6 {
		t.Fatalf("mismatch health = %+v", health)
	}
}

func TestWorkerRejectsExpiredInstructionAndManifest(t *testing.T) {
	dir, config := t.TempDir(), filepath.Join(t.TempDir(), "bird.conf")
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	worker, err := Open(dir, BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: config, Socket: dir + "/bird.ctl",
		Run: func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}, new(fakeKernel))
	if err != nil {
		t.Fatal(err)
	}
	machine := []byte("0123456789abcdef")
	intent := &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true}
	plan := &artifact.RouterPlan{Intent: intent, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "none"}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: machine}, Revision: 1, ContentSha256: digest[:]}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{MachineId: machine, Desired: desired,
		SchemaVersion: 1, ExpiresAtMs: 4_000_000_000_000, Payload: &artifact.Manifest_Routing{Routing: plan}})
	if err != nil {
		t.Fatal(err)
	}
	artifactID := sha256.Sum256(manifest)
	if err := os.WriteFile(filepath.Join(dir, "artifacts", hex.EncodeToString(artifactID[:])), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	instruction := &control.Instruction{Desired: desired, FullSnapshot: true, Routing: intent, ArtifactSha256: artifactID[:], ExecuteBeforeUnix: 1}
	result, err := worker.Execute(context.Background(), &local.ExecuteRequest{SchemaVersion: 1, SessionEpoch: 1, Instruction: instruction})
	if err != nil || result.State != control.ResultState_FAILED || result.ErrorCode != "invalid_instruction" {
		t.Fatalf("expired instruction result = %+v, %v", result, err)
	}
	expired, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{MachineId: machine, Desired: desired,
		SchemaVersion: 1, ExpiresAtMs: 1, Payload: &artifact.Manifest_Routing{Routing: plan}})
	if err != nil {
		t.Fatal(err)
	}
	expiredID := sha256.Sum256(expired)
	if err := os.WriteFile(filepath.Join(dir, "artifacts", hex.EncodeToString(expiredID[:])), expired, 0600); err != nil {
		t.Fatal(err)
	}
	instruction.ArtifactSha256, instruction.ExecuteBeforeUnix = expiredID[:], 4_000_000_000
	result, err = worker.Execute(context.Background(), &local.ExecuteRequest{SchemaVersion: 1, SessionEpoch: 1, Instruction: instruction})
	if err != nil || result.State != control.ResultState_FAILED || result.ErrorCode != "invalid_artifact" {
		t.Fatalf("expired manifest result = %+v, %v", result, err)
	}
}

func TestWorkerRestoresPreviousTunnelAndRetiresItOnDisable(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reject := false
	kernel := new(fakeKernel)
	w, err := Open(dir, BIRDSpeaker{Binary: "bird", Client: "birdc", Socket: dir + "/bird.ctl", ConfigPath: dir + "/bird.conf",
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if reject && name == "birdc" {
				reject = false
				return nil, os.ErrInvalid
			}
			return []byte("Daemon is up and running\nReconfigured"), nil
		}}, kernel)
	if err != nil {
		t.Fatal(err)
	}
	machine := randomBytes(16)
	target := &control.Target{ResourceId: machine, AssignmentId: randomBytes(16), Module: control.Module_ROUTING}
	apply := func(rev uint64, enabled bool) *control.Result {
		t.Helper()
		intent := &control.RoutingIntent{Engine: control.RoutingIntent_BIRD, Enabled: enabled, BgpEnabled: enabled}
		plan := &artifact.RouterPlan{Intent: intent, RouterIdV4: []byte{192, 0, 2, 1}, LocalAsn: 64512, FibMode: "filtered"}
		if enabled {
			link := &control.BackboneLink{LinkId: randomBytes(16), KeyGeneration: 1, PeerRoutingAssignmentId: randomBytes(16)}
			intent.EnabledWireguardLinks = []*control.BackboneLink{link}
			plan.Links = []*artifact.Link{{Intent: link, ListenPort: 51820, PeerTunnelIp: []byte{10, 0, 0, 2}, LocalAddress: "10.0.0.1/32", EndpointIp: []byte{192, 0, 2, 2}, EndpointPort: 51821,
				Mtu: 1380, PeerPublicKey: randomBytes(32), PrivateKey: randomBytes(32), AllowedPrefixes: []string{"192.0.2.0/24"}}}
		}
		content, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		desired := &control.Version{Target: target, Revision: rev, ContentSha256: sum[:]}
		manifest, err := proto.Marshal(&artifact.Manifest{SchemaVersion: 1, Desired: desired, MachineId: machine, ExpiresAtMs: 4000000000000, Payload: &artifact.Manifest_Routing{Routing: plan}})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(manifest)
		if err = os.WriteFile(filepath.Join(dir, "artifacts", hex.EncodeToString(digest[:])), manifest, 0600); err != nil {
			t.Fatal(err)
		}
		res, err := w.Execute(t.Context(), &local.ExecuteRequest{SchemaVersion: 1, LocalHandle: digest[:], SessionEpoch: 1, Instruction: &control.Instruction{Desired: desired,
			OperationId: randomBytes(16), ArtifactSha256: digest[:], Routing: intent, ExecuteBeforeUnix: 4000000000, FullSnapshot: true}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if got := apply(1, true); got.State != control.ResultState_VERIFIED || len(kernel.links) != 1 {
		t.Fatal(got)
	}
	before := kernel.links[0]
	reject = true
	if got := apply(2, true); got.ErrorCode != "bird_reload_failed" || len(kernel.links) != 1 || kernel.links[0] != before || got.Active.Revision != 1 {
		t.Fatal(got, kernel.links)
	}
	if got := apply(3, false); got.State != control.ResultState_VERIFIED || len(kernel.links) != 0 {
		t.Fatal(got, kernel.links)
	}
	if got := apply(1, true); got.ErrorCode != "stale_revision" || len(kernel.links) != 0 {
		t.Fatal(got, kernel.links)
	}
}

type portKernel struct {
	ports    map[string]int
	calls    []int
	failZero bool
}

func (k *portKernel) Remove(name string) error { delete(k.ports, name); return nil }
func (k *portKernel) Apply(l WireGuardLink) error {
	k.calls = append(k.calls, l.ListenPort)
	if k.failZero && l.ListenPort == 0 {
		return os.ErrInvalid
	}
	for name, p := range k.ports {
		if p != 0 && name != l.Name && p == l.ListenPort {
			return os.ErrExist
		}
	}
	k.ports[l.Name] = l.ListenPort
	return nil
}
func TestStageLinksLeavesStablePeersAndReversesPortCycles(t *testing.T) {
	active := []*WireGuardLink{{Name: "a", ListenPort: 51820}, {Name: "b", ListenPort: 51821}, {Name: "stable", ListenPort: 51822}}
	k := &portKernel{ports: map[string]int{"a": 51820, "b": 51821, "stable": 51822}}
	undo, code := stageLinks(k, active, active)
	if code != "" || undo() != nil || len(k.calls) != 0 {
		t.Fatal("BGP-only reload changed links", code, k.calls)
	}
	swapped := []*WireGuardLink{{Name: "a", ListenPort: 51821}, {Name: "b", ListenPort: 51820}, active[2]}
	undo, code = stageLinks(k, active, swapped)
	if code != "" || len(k.calls) != 3 || k.ports["a"] != 51821 || k.ports["b"] != 51820 {
		t.Fatal(code, k.calls)
	}
	if err := undo(); err != nil || k.ports["a"] != 51820 || k.ports["b"] != 51821 {
		t.Fatal(err, k.ports)
	}
	k.failZero = true
	undo, code = stageLinks(k, active, swapped)
	if code != "wireguard_apply_failed" || undo() != nil {
		t.Fatal("ignored port release failure", code)
	}
	for _, p := range k.calls {
		if p == 51822 {
			t.Fatal("unrelated device reset")
		}
	}
}
