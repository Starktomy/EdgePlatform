package proxycontrol

import (
	"bytes"
	"testing"
)

func TestPickEgressPrefersDedicatedAndRejectsAmbiguousDedicated(t *testing.T) {
	principal := [16]byte{1}
	other := [16]byte{2}
	dedicated := egressCandidate{id: [16]byte{9}, dedicated: principal, hasDedicated: true}
	shared := egressCandidate{id: [16]byte{5}}
	if got := pickEgress([]egressCandidate{shared, dedicated}, map[[16]byte]bool{principal: true}); !bytes.Equal(got, dedicated.id[:]) {
		t.Fatalf("single principal egress = %x", got)
	}
	if got := pickEgress([]egressCandidate{shared, dedicated}, map[[16]byte]bool{principal: true, other: true}); !bytes.Equal(got, shared.id[:]) {
		t.Fatalf("multi principal egress = %x", got)
	}
	if got := pickEgress([]egressCandidate{dedicated}, map[[16]byte]bool{other: true}); got != nil {
		t.Fatalf("dedicated address leaked to another principal: %x", got)
	}
}

func TestPickEgressRejectsUnownedExclusivePool(t *testing.T) {
	principal := [16]byte{1}
	exclusive := egressCandidate{id: [16]byte{7}, exclusive: true}
	if got := pickEgress([]egressCandidate{exclusive}, map[[16]byte]bool{principal: true}); got != nil {
		t.Fatalf("unowned exclusive egress selected: %x", got)
	}
}
