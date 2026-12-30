//go:build linux

package routing

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Two redundant reflectors and two clients on a private LAN. Clients have
// no session with one another. Only an explicit subset may be reflected.
func reflectorFixture(n int) Config {
	addr := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1)) }
	cfg := Config{RouterID: addr(n), LocalASN: 64512, BGPEnabled: true, FibMode: "none"}
	permitted := netip.MustParsePrefix("198.51.100.0/24")
	restricted := netip.MustParsePrefix("203.0.113.0/24")
	if n == 2 {
		cfg.Origin = []netip.Prefix{permitted, restricted}
	}
	for i := range 4 {
		if n == i || n >= 2 && i >= 2 {
			continue
		}
		peer := Peer{LocalIP: addr(n), RemoteIP: addr(i), RemoteASN: cfg.LocalASN, MaxPrefixes: 20, Multihop: 1}
		switch n {
		case 0, 1:
			peer.RRClient = i >= 2
			if i == 2 {
				peer.Import = []netip.Prefix{permitted, restricted}
			} else {
				peer.Reflect = []netip.Prefix{permitted}
				if i < 2 {
					peer.Import = []netip.Prefix{permitted}
				}
			}
		case 2:
			peer.Export = cfg.Origin
		case 3:
			peer.Import = []netip.Prefix{permitted, restricted}
		}
		cfg.Peers = append(cfg.Peers, peer)
	}
	return cfg
}

func TestReflectionPolicy(t *testing.T) {
	cfg := reflectorFixture(0)
	raw, err := Render(cfg)
	if err != nil || strings.Count(string(raw), "rr client;") != 2 || strings.Count(string(raw), "rr cluster id 192.0.2.1;") != 2 {
		t.Fatalf("invalid reflector: %s %v", raw, err)
	}
	for i, alter := range []func(*Config){
		func(c *Config) { c.Peers[2].RemoteASN++ },
		func(c *Config) { c.Peers[1].RemoteASN++ },
		func(c *Config) { c.Peers[1].ImportFullTable = true; c.Peers[1].Import = nil },
		func(c *Config) { c.Peers[1].RRClient = false },
		func(c *Config) { c.Peers[2].Reflect = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} },
		func(c *Config) { c.Origin = c.Peers[2].Reflect },
		func(c *Config) { c.Peers[2].Reflect = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")} },
	} {
		bad := reflectorFixture(0)
		alter(&bad)
		if _, err := Render(bad); err == nil {
			t.Errorf("accepted invalid reflection policy %d", i)
		}
	}
}

func TestIsolatedRedundantReflectors(t *testing.T) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires BIRD and private namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
	defer cancel()
	ns, start, _ := isolatedBridge(t, ctx, 3)
	if ns == nil {
		return
	}
	dir := t.TempDir()
	var speakers [4]*exec.Cmd
	var sockets [4]string
	for i, prefix := range append([][]string{nil}, ns...) {
		cfg := reflectorFixture(i)
		raw, err := Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		base := filepath.Join(dir, fmt.Sprintf("r%d", i))
		sockets[i] = base + ".ctl"
		if err = writePrivate(base+".conf", raw); err != nil {
			t.Fatal(err)
		}
		speakers[i] = start(append(prefix, "bird", "-f", "-c", base+".conf", "-s", sockets[i], "-P", base+".pid")...)
	}
	query := func(i int, cmd string) string {
		v, _ := exec.CommandContext(ctx, "birdc", "-s", sockets[i], cmd).CombinedOutput()
		return string(v)
	}
	wait := func(want int) {
		t.Helper()
		for end := time.Now().Add(21 * time.Second); ; {
			rib := query(3, "show route all")
			// BIRD can announce the two prefixes in distinct updates. Wait
			// for the input route on both reflectors before checking export.
			inputsReady := want == 1 || (strings.Contains(query(0, "show route all"), "203.0.113.0/24") &&
				strings.Contains(query(1, "show route all"), "203.0.113.0/24"))
			if inputsReady && strings.Contains(rib, "198.51.100.0/24") && strings.Count(rib, "BGP.originator_id: 192.0.2.3") == want && strings.Count(rib, "BGP.next_hop: 192.0.2.3") == want && strings.Count(rib, "BGP.cluster_list:") == want {
				if strings.Contains(rib, "203.0.113.0/24") {
					t.Fatal("restricted prefix escaped reflector filter")
				}
				if want == 1 && !strings.Contains(rib, "BGP.cluster_list: 192.0.2.2") {
					t.Fatalf("unexpected surviving path: %s", rib)
				}
				return
			}
			if time.Now().After(end) {
				t.Fatalf("wanted %d paths, RIB: %s, protocols: %s", want, rib, query(3, "show protocols"))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	wait(2)
	if !strings.Contains(query(0, "show route all"), "203.0.113.0/24") {
		t.Fatal("restricted test route missing on RR")
	}
	if err := speakers[0].Process.Kill(); err != nil {
		t.Fatal(err)
	}
	wait(1)
}
