// Package wafevidence validates the bounded rule evidence accepted by both
// the durable node queue and the authenticated control-plane receiver.
package wafevidence

import control "edge.local/platform/contracts/gen/control/v1"

func Valid(line *control.CDNAccessLine) bool {
	if line == nil || len(line.WafHits) > 128 {
		return false
	}
	var prev uint32
	for i, h := range line.WafHits {
		if h == nil || len(h.ProtoReflect().GetUnknown()) > 0 || h.Priority > 1_000_000 || i > 0 && prev >= h.Priority {
			return false
		}
		prev = h.Priority
		switch h.Decision {
		case "observe", "cleared", "uninspected":
		case "block", "challenge":
			if line.Status != 403 || i+1 != len(line.WafHits) {
				return false
			}
		case "rate_limit":
			if line.Status != 429 || i+1 != len(line.WafHits) {
				return false
			}
		case "reject_body":
			if (line.Status != 413 && line.Status != 415 && line.Status != 400 && line.Status != 503) || i+1 != len(line.WafHits) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
