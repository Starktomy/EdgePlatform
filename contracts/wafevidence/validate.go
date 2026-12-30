// Package wafevidence validates the bounded rule evidence accepted by both
// the durable node queue and the authenticated control-plane receiver.
package wafevidence

import (
	_ "embed"
	"slices"
	"strconv"
	"strings"

	control "edge.local/platform/contracts/gen/control/v1"
)

//go:embed crs-4.25.3.txt
var ids string

var managedIDs = func() map[uint32]bool {
	result := make(map[uint32]bool)
	for _, s := range strings.Fields(ids) {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			panic("bad embedded CRS rule ID")
		}
		result[uint32(n)] = true
	}
	return result
}()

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
		if h.CrsPhase > 4 || len(h.CrsRuleIds) > 16 || (len(h.CrsRuleIds) == 0) != (h.CrsPhase == 0) || h.CrsPhase != 0 && h.Decision != "block" && h.Decision != "observe" {
			return false
		}
		for i, id := range h.CrsRuleIds {
			if !managedIDs[id] || slices.Contains(h.CrsRuleIds[:i], id) {
				return false
			}
		}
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
