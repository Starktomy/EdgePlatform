package worker

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestParseSOCKSUDPPublicDestination(t *testing.T) {
	raw := []byte{0, 0, 0, 4}
	raw = append(raw, netip.MustParseAddr("2606:4700:4700::1111").AsSlice()...)
	raw = append(raw, 0x01, 0xbb, 'x', 'y')
	got, payload, err := parseSOCKSUDP(raw)
	if err != nil || got != "[2606:4700:4700::1111]:443" || string(payload) != "xy" {
		t.Fatalf("parsed UDP request = %q %q %v", got, payload, err)
	}
	if _, _, err := parseSOCKSUDP([]byte{0, 0, 1, 1, 127, 0, 0, 1, 0, 53}); err == nil {
		t.Fatal("accepted fragmented UDP request")
	}
}

func TestPublicSocksHandshakeAcceptsUDPAssociation(t *testing.T) {
	w := &Worker{public: true}
	var out bytes.Buffer
	raw := []byte{5, 2, 0, 2, 1, 4, 'u', 's', 'e', 'r', 3, 'p', 'a', 's', 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	target, udp, ok := w.socksHandshake(bytes.NewReader(raw), &out, func(user, pass string) authDecision {
		if user != "user" || pass != "pas" {
			t.Fatalf("credentials %q %q", user, pass)
		}
		return authAccepted
	})
	if !ok || !udp || target != "0.0.0.0:0" {
		t.Fatalf("UDP association = %q, %v, %v", target, udp, ok)
	}
	if !bytes.Equal(out.Bytes(), []byte{5, 2, 1, 0}) {
		t.Fatalf("method response = %x", out.Bytes())
	}
}
