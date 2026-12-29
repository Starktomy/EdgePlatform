package routing

import (
	"bytes"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
		"import limit 1000000 action block;", "net ~ [2001:db8::/32] then accept; reject;",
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

func TestSingleHopIBGPUsesDirectGateway(t *testing.T) {
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "full"}
	cfg.Peers = []Peer{{LocalIP: netip.MustParseAddr("10.20.0.1"), RemoteIP: netip.MustParseAddr("10.20.0.2"),
		RemoteASN: cfg.LocalASN, MaxPrefixes: 10, BFD: true}}
	for _, hops := range []uint32{1, 2} {
		cfg.Peers[0].Multihop = hops
		out, err := Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "\n  direct;\n") != (hops == 1) ||
			strings.Contains(string(out), "\n  multihop 2;\n") != (hops == 2) {
			t.Fatalf("unexpected hop policy for iBGP with %d hops: %s", hops, out)
		}
	}
}

func TestBIRDParser(t *testing.T) {
	for _, mode := range []string{"none", "default", "filtered", "full"} {
		t.Run(mode, func(t *testing.T) {
			cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: mode,
				Origin: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")},
				Peers: []Peer{
					{LocalIP: netip.MustParseAddr("192.0.2.1"), RemoteIP: netip.MustParseAddr("192.0.2.2"), RemoteASN: 64513, Multihop: 1, MaxPrefixes: 1000000, ImportFullTable: true, BFD: true},
					{LocalIP: netip.MustParseAddr("2001:db8::1"), RemoteIP: netip.MustParseAddr("2001:db8::2"), RemoteASN: 64514, Multihop: 2, MaxPrefixes: 100000,
						Export: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")}, BFD: true, MD5: "test-pass"},
				}}
			if mode == "default" {
				cfg.Peers[1].Import = []netip.Prefix{netip.MustParsePrefix("::/0")}
			}
			data, err := Render(cfg)
			if err != nil {
				t.Fatal(err)
			}
			content := string(data)
			if strings.Contains(content, "if net ~ [::/0] then accept; reject;") != (mode == "default") {
				t.Fatalf("unexpected default import: %s", content)
			}
			if strings.Contains(content, "export all;") != (mode == "full") || strings.Count(content, "protocol bfd ") != 1 ||
				!strings.Contains(content, "filter edge_export_edge_peer_c0000202 { reject; }") ||
				!strings.Contains(content, "source = RTS_STATIC && net ~") || !strings.Contains(content, "if net.len > 0") {
				t.Fatalf("unexpected policy: %s", content)
			}
			binary, err := exec.LookPath("bird")
			if err != nil {
				t.Skip("install BIRD 2 to run the parser")
			}
			path := filepath.Join(t.TempDir(), "bird.conf")
			if err = os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if output, err := exec.CommandContext(t.Context(), binary, "-p", "-c", path).CombinedOutput(); err != nil {
				t.Fatalf("BIRD parser: %v: %s", err, output)
			}
		})
	}
}

func TestExplicitDefaultRouteImport(t *testing.T) {
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "default"}
	cfg.Peers = []Peer{{LocalIP: cfg.RouterID, RemoteIP: netip.MustParseAddr("192.0.2.2"), RemoteASN: 64513, MaxPrefixes: 10, Multihop: 1}}
	peer := &cfg.Peers[0]
	peer.Import = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	out, err := Render(cfg)
	if err != nil || !bytes.Contains(out, []byte("if net ~ [0.0.0.0/0] then accept; reject;")) {
		t.Fatalf("missing explicit default import: %s %v", out, err)
	}
	peer.Export = peer.Import
	if _, err := Render(cfg); err == nil {
		t.Fatal("default export was accepted")
	}
	peer.Export = nil
	for _, bad := range []string{"::/0", "192.0.2.1/0", "0.0.0.0/1", "192.0.2.1/24"} {
		peer.Import[0] = netip.MustParsePrefix(bad)
		if _, err := Render(cfg); err == nil {
			t.Fatalf("accepted invalid prefix %s", bad)
		}
	}
}

func TestRenderRPKIAndECMPAreExplicit(t *testing.T) {
	cfg := Config{
		RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "full",
		ECMP: true, ECMPMax: 8, RPKI: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:3323")},
		Peers: []Peer{{LocalIP: netip.MustParseAddr("192.0.2.1"), RemoteIP: netip.MustParseAddr("192.0.2.2"),
			RemoteASN: 64513, MaxPrefixes: 1000000, Multihop: 1, ImportFullTable: true}},
	}
	rendered, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"roa4 table edge_roa4;", "roa6 table edge_roa6;", "protocol rpki edge_rpki0",
		`remote "192.0.2.10" port 3323;`, "merge paths on limit 8;",
		"if roa_check(edge_roa4, net, bgp_path.last) = ROA_INVALID then reject;",
	} {
		if !bytes.Contains(rendered, []byte(want)) {
			t.Fatalf("missing %q in:\n%s", want, rendered)
		}
	}
	if bytes.Count(rendered, []byte("merge paths on limit 8;")) != 2 {
		t.Fatalf("ECMP must cover IPv4 and IPv6 kernel channels:\n%s", rendered)
	}
	if binary, err := exec.LookPath("bird"); err == nil {
		path := filepath.Join(t.TempDir(), "bird.conf")
		if err = os.WriteFile(path, rendered, 0600); err != nil {
			t.Fatal(err)
		}
		if output, parseErr := exec.CommandContext(t.Context(), binary, "-p", "-c", path).CombinedOutput(); parseErr != nil {
			t.Fatalf("BIRD parser rejected RPKI/ECMP configuration: %v: %s", parseErr, output)
		}
	}
}

func TestBFDRecoveryOnlyTunesInternalSessions(t *testing.T) {
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "full"}
	for _, tc := range []struct {
		asn  uint32
		bfd  bool
		fast bool
	}{{64512, true, true}, {64512, false, false}, {64513, true, false}} {
		cfg.Peers = []Peer{{LocalIP: cfg.RouterID, RemoteIP: netip.MustParseAddr("192.0.2.2"), RemoteASN: tc.asn, BFD: tc.bfd, MaxPrefixes: 8, Multihop: 1}}
		data, err := Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, option := range []string{"error wait time 1, 5;", "connect delay time 1;", "connect retry time 5;"} {
			if strings.Contains(string(data), option) != tc.fast {
				t.Fatalf("unexpected %s for %+v", option, tc)
			}
		}
	}
}
