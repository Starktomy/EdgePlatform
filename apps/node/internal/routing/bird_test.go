package routing

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestRenderProducesDefaultDenyBIRDConfig(t *testing.T) {
	cfg := Config{
		RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "filtered",
		Origin: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")},
		Peers: []Peer{{
			LocalIP: netip.MustParseAddr("2001:db8:2::1"), RemoteIP: netip.MustParseAddr("2001:db8:2::2"),
			RemoteASN: 53667, MaxPrefixes: 1_000_000, Multihop: 2, MD5: "test-only-password",
			Import: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
			Export: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")}, BFD: true,
		}},
	}
	rendered, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"router id 192.0.2.1;", "local 2001:db8:2::1 as 64512;",
		"neighbor 2001:db8:2::2 as 53667;", "multihop 2;", "password \"test-only-password\";",
		"import limit 1000000 action block;", "ipv6 net ~ [2001:db8::/32] then accept; reject;",
		"route 2001:db8:100::/48 reject;", "bfd on;",
	} {
		if !bytes.Contains(rendered, []byte(want)) {
			t.Fatalf("missing %q in:\n%s", want, rendered)
		}
	}
	if bytes.Contains(rendered, []byte("ospf")) {
		t.Fatal("OSPF should not be emitted")
	}
}

func TestRenderRejectsInjectionAndImplicitAccept(t *testing.T) {
	base := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "none"}
	base.Peers = []Peer{{LocalIP: netip.MustParseAddr("192.0.2.1"), RemoteIP: netip.MustParseAddr("192.0.2.2"),
		RemoteASN: 64513, MaxPrefixes: 10, Multihop: 1, Import: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}
	if _, err := Render(base); err == nil {
		t.Fatal("default-route import was accepted")
	}
	base.Peers[0].Import = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	base.Peers[0].MD5 = "bad\"injection"
	if _, err := Render(base); err == nil {
		t.Fatal("quote injection was accepted")
	}
}
