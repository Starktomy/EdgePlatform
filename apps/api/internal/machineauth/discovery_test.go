package machineauth

import (
	"testing"
)

func TestDiscoveryMachineName(t *testing.T) {
	id := []byte{0xab, 0xcd, 0xef, 0x01, 0x02}
	got := discoveryMachineName("edge-hk", 3, id)
	want := "edge-hk-03-abcdef"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
