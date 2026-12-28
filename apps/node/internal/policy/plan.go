// Package policy checks local deployment invariants after signature and scope verification.
package policy

import "errors"

type Plan struct {
	Module, Engine string
	Enabled, BGP   bool
	WireGuardLinks int
}

// WireGuardRequired is based on the authorized plan, not session liveness.
// An error preserves the previous deployment, never requesting link removal.
func WireGuardRequired(p Plan) (bool, error) {
	switch p.Module {
	case "cdn", "proxy":
		if p.Engine != "" || p.BGP || p.WireGuardLinks != 0 {
			return false, errors.New("network fields on non-routing plan")
		}
		return false, nil
	case "routing":
		if p.WireGuardLinks < 0 || p.Engine != "bird" || (!p.Enabled && p.BGP) {
			return false, errors.New("invalid BIRD plan")
		}
		if p.WireGuardLinks > 0 && (!p.Enabled || !p.BGP) {
			return false, errors.New("backbone requires BGP")
		}
		return p.WireGuardLinks > 0, nil
	default:
		return false, errors.New("unknown module")
	}
}
