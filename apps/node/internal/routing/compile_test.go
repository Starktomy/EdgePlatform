package routing

import (
	"bytes"
	"net/netip"
	"testing"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
)

func TestCompileRouterPlanBuildsBGPAndKernelWireGuard(t *testing.T) {
	plan := &artifact.RouterPlan{
		Intent: &control.RoutingIntent{
			Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true,
			EnabledWireguardLinks: []*control.BackboneLink{{LinkId: bytes.Repeat([]byte{1}, 16), PeerRoutingAssignmentId: bytes.Repeat([]byte{2}, 16), KeyGeneration: 1}},
		},
		LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "filtered",
		OriginPrefixes: []string{"2001:db8:100::/48"},
		Ecmp:           true, EcmpMaxPaths: 4, RpkiServers: []string{"192.0.2.10:3323"},
		Peers: []*artifact.Peer{{
			Id: bytes.Repeat([]byte{3}, 16), LocalIp: netip.MustParseAddr("2001:db8:2::1").AsSlice(),
			RemoteIp: netip.MustParseAddr("2001:db8:2::2").AsSlice(), PeerAsn: 53667,
			MaxPrefixes: 1_000_000, Multihop: 2, Password: "test-only-password", Bfd: true,
			ImportPrefixes: []string{"2001:db8::/32"}, ExportPrefixes: []string{"2001:db8:100::/48"},
		}},
		Links: []*artifact.Link{{
			Intent:        &control.BackboneLink{LinkId: bytes.Repeat([]byte{1}, 16), PeerRoutingAssignmentId: bytes.Repeat([]byte{2}, 16), KeyGeneration: 1},
			PeerPublicKey: bytes.Repeat([]byte{4}, 32), EndpointIp: netip.MustParseAddr("198.51.100.1").AsSlice(),
			EndpointPort: 51820, ListenPort: 51821, PeerTunnelIp: []byte{10, 0, 0, 1}, Mtu: 1380, AllowedPrefixes: []string{"10.0.0.0/24"},
			LocalAddress: "10.0.0.2/32", PrivateKey: bytes.Repeat([]byte{5}, 32),
		}},
	}
	cfg, links, err := Compile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RouterID != netip.MustParseAddr("192.0.2.1") || len(cfg.Peers) != 1 || !cfg.Peers[0].BFD ||
		len(cfg.Peers[0].Import) != 1 || len(links) != 1 || links[0].MTU != 1380 ||
		links[0].ListenPort != 51821 || links[0].Endpoint.Port() != 51820 || links[0].LocalAddress.String() != "10.0.0.2/32" ||
		!cfg.ECMP || cfg.ECMPMax != 4 || len(cfg.RPKI) != 1 || cfg.RPKI[0] != netip.MustParseAddrPort("192.0.2.10:3323") {
		t.Fatalf("compiled plan = %+v %+v", cfg, links)
	}
	if !bytes.HasPrefix([]byte(links[0].Name), []byte("edgewg")) {
		t.Fatalf("link name = %q", links[0].Name)
	}
	rendered, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rendered, []byte("bfd on;")) || !bytes.Contains(rendered, []byte("import limit 1000000 action block;")) ||
		!bytes.Contains(rendered, []byte("merge paths on limit 4;")) || !bytes.Contains(rendered, []byte("protocol rpki edge_rpki0")) ||
		!bytes.Contains(rendered, []byte("roa_check(edge_roa6, net, bgp_path.last) = ROA_INVALID")) {
		t.Fatalf("BIRD config = %s", rendered)
	}
}

func TestCompileRejectsInvalidCommercialRoutingFeatures(t *testing.T) {
	base := &artifact.RouterPlan{
		Intent:   &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true},
		LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "filtered",
	}
	base.Ecmp = true
	base.EcmpMaxPaths = 1
	if _, _, err := Compile(base); err == nil {
		t.Fatal("accepted a single-nexthop ECMP limit")
	}
	base.Ecmp, base.EcmpMaxPaths = false, 0
	base.RpkiServers = []string{"rpki.example.net:3323"}
	if _, _, err := Compile(base); err == nil {
		t.Fatal("accepted a DNS name for BIRD RTR")
	}
	base.RpkiServers = []string{"192.0.2.1:3323"}
	base.Intent.BgpEnabled = false
	if _, _, err := Compile(base); err == nil {
		t.Fatal("accepted RPKI without BGP")
	}
}

func TestCompileRejectsInvalidWireGuardMaterial(t *testing.T) {
	plan := &artifact.RouterPlan{
		Intent:   &control.RoutingIntent{Enabled: true, Engine: control.RoutingIntent_BIRD, BgpEnabled: true},
		LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "none",
		Links: []*artifact.Link{{
			Intent:        &control.BackboneLink{LinkId: bytes.Repeat([]byte{1}, 16)},
			PeerPublicKey: bytes.Repeat([]byte{4}, 32), EndpointIp: []byte{198, 51, 100, 1}, EndpointPort: 51820,
			Mtu: 1380, AllowedPrefixes: []string{"10.0.0.0/24"}, LocalAddress: "10.0.0.2/32", PrivateKey: []byte{1},
		}},
	}
	if _, _, err := Compile(plan); err == nil {
		t.Fatal("short WireGuard private key was accepted")
	}
}
