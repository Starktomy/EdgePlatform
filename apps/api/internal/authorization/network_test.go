package authorization

import "testing"

func TestNetworkGrant(t *testing.T) {
	g := NetworkGrant{true, true, true, true, true, true, true, map[string]bool{"staff.network.apply": true}}
	if !g.Allows("apply") || g.Allows("plan") || g.Allows("unknown") {
		t.Fatal("scope")
	}
	for i := range 7 {
		current := g
		fields := []*bool{&current.StaffEndpoint, &current.StaffSession, &current.MFA, &current.ScopeMatches, &current.Fresh, &current.IndependentApproval, &current.SamePlan}
		*fields[i] = false
		if current.Allows("apply") {
			t.Errorf("missing precondition %d", i)
		}
	}
}
