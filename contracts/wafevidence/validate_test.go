package wafevidence

import (
	control "edge.local/platform/contracts/gen/control/v1"
	"testing"
)

func TestPinnedRuleIDs(t *testing.T) {
	h := &control.WAFHit{Priority: 7, Decision: "block", CrsPhase: 2, CrsRuleIds: []uint32{949110}}
	l := &control.CDNAccessLine{Status: 403, WafHits: []*control.WAFHit{h}}
	if !Valid(l) {
		t.Fatal("pinned inbound rule rejected")
	}
	for _, ids := range [][]uint32{{0}, {999999}, {949110, 949110}, nil} {
		h.CrsRuleIds = ids
		if Valid(l) {
			t.Fatal("accepted invalid IDs")
		}
	}
	h.CrsRuleIds = []uint32{949110}
	h.CrsPhase = 5
	if Valid(l) {
		t.Fatal("invalid inspection phase")
	}
	h.CrsPhase = 2
	h.Decision = "challenge"
	if Valid(l) {
		t.Fatal("attributed challenge to CRS")
	}
}
