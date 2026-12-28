// Package authorization checks trusted authorization facts, never raw client claims.
package authorization

// NetworkGrant is built from the current staff session, RBAC and the stored change.
// All grant fields must be checked again in the execution transaction.
type NetworkGrant struct {
	StaffEndpoint, StaffSession, MFA, ScopeMatches, Fresh, IndependentApproval, SamePlan bool
	Permissions                                                                          map[string]bool
}

func (g NetworkGrant) Allows(action string) bool {
	if !g.StaffEndpoint || !g.StaffSession || !g.MFA || !g.ScopeMatches || !g.Permissions["staff.network."+action] {
		return false
	}
	switch action {
	case "read":
		return true
	case "plan":
		return g.Fresh
	case "approve", "apply":
		return g.Fresh && g.IndependentApproval && g.SamePlan
	default:
		return false
	}
}
