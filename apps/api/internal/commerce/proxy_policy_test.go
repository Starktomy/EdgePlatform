package commerce

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

func TestForwardAccessPolicyLifecycle(t *testing.T) {
	f := newForwardFixture(t)
	created, err := f.CreateForwardLogin(f.ctx, f.actor, f.project, "create-policy-account", f.right, "policy_user")
	if err != nil {
		t.Fatal(err)
	}
	pathID := created.ID
	policyInput := func(connections, devices uint32, rate string, sources ...string) proxycontrol.PolicyUpdate {
		return proxycontrol.PolicyUpdate{MaxConnections: connections, MaxDevices: devices, RateBps: rate, Sources: sources}
	}
	before := f.state("offline")
	if before.AccessPolicy.Revision != "0" || before.AccessPolicy.RateBps != "0" || len(before.AccessPolicy.Sources) != 0 {
		t.Fatalf("initial policy = %+v", before.AccessPolicy)
	}
	if _, err := f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "bad", pathID, 0,
		policyInput(0, 0, "bad")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid policy = %v", err)
	}
	firstInput := policyInput(3, 2, "012000000", "203.0.113.9/24", "2001:db8::1/32", "203.0.113.0/24")
	first, err := f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "policy-one", pathID, 0, firstInput)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != "1" || first.RateBps != "12000000" || !slices.Equal(first.Sources,
		[]string{"2001:db8::/32", "203.0.113.0/24"}) || first.ID == "" {
		t.Fatalf("saved policy = %+v", first)
	}
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	compiled, err := proxycontrol.LoadPoliciesTx(f.ctx, tx, [][]byte{mustHexStrict(first.ID)})
	if err != nil {
		t.Fatalf("load signed policy: %v", err)
	}
	var policyID [16]byte
	copy(policyID[:], mustHexStrict(first.ID))
	if compiled[policyID] == nil || compiled[policyID].MaxConnections != 3 || len(compiled[policyID].Sources) != 2 ||
		compiled[policyID].Sources[1] != "203.0.113.0/24" || compiled[policyID].RateBps != 12000000 {
		t.Fatalf("compiled policy = %+v", compiled[policyID])
	}
	f.count(1, "SELECT COUNT(*) FROM forward_control WHERE revision=3")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='forward.policy.set'")
	replay, err := f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "policy-one", pathID, 0, firstInput)
	if err != nil || !reflect.DeepEqual(replay, first) {
		t.Fatalf("policy replay = %+v, %v", replay, err)
	}
	if _, err = f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "different-key", pathID, 0, firstInput); !errors.Is(err, proxycontrol.ErrPolicyRevision) {
		t.Fatalf("stale policy write = %v", err)
	}
	listed := f.state("offline")
	if !reflect.DeepEqual(listed.AccessPolicy, first) {
		t.Fatalf("listed policy = %+v, want %+v", listed.AccessPolicy, first)
	}
	second, err := f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "policy-two", pathID, 1,
		policyInput(0, 0, "0"))
	if err != nil || second.Revision != "2" || second.ID == first.ID || len(second.Sources) != 0 || second.MaxConnections != 0 {
		t.Fatalf("cleared policy = %+v, %v", second, err)
	}
	f.count(1, "SELECT COUNT(*) FROM forward_control WHERE revision=4")
	f.count(2, "SELECT COUNT(*) FROM proxy_policies WHERE principal_id=UNHEX(?)", pathID)
	unchanged, err := f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "policy-same", pathID, 2,
		policyInput(0, 0, "0"))
	if err != nil || !reflect.DeepEqual(unchanged, second) {
		t.Fatalf("unchanged policy = %+v, %v", unchanged, err)
	}
	f.count(1, "SELECT COUNT(*) FROM forward_control WHERE revision=4")
	if _, err = f.UpdateForwardPolicy(f.ctx, f.actor, f.project, "wrong-project", newID(), 0,
		firstInput); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-project policy write = %v", err)
	}
}
