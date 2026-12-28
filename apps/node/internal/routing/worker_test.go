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
