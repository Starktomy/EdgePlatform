package agent

import (
	"crypto/sha256"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestRoutingCommandRequiresMatchingIntentAndManifest(t *testing.T) {
	machine := random(16)
	intent := &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true}
	plan := &artifact.RouterPlan{Intent: intent, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "none"}
	planRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	content := sha256.Sum256(planRaw)
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: random(16)}, Revision: 1, ContentSha256: content[:]}
	instruction := &control.Instruction{
		JobId: random(16), OperationId: random(16), ArtifactId: random(16),
		CoordinatorEpoch: 1, Phase: control.Phase_APPLY, Desired: desired, FullSnapshot: true,
		ArtifactSha256: make([]byte, 32), ExecuteBeforeUnix: time.Now().Add(time.Minute).Unix(), Routing: intent,
	}
	if !validCommand(instruction, machine) {
		t.Fatal("valid routing command rejected")
	}
	missing := proto.Clone(instruction).(*control.Instruction)
	missing.Routing = nil
	if validCommand(missing, machine) {
		t.Fatal("routing command without immutable intent accepted")
	}
	manifest, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{
		MachineId: machine, Desired: desired, SchemaVersion: 1,
		ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(), Payload: &artifact.Manifest_Routing{Routing: plan},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(manifest)
	instruction.ArtifactSha256 = digest[:]
	if _, err = validateManifest(manifest, machine, instruction, time.Now()); err != nil {
		t.Fatalf("valid routing manifest rejected: %v", err)
	}
}
