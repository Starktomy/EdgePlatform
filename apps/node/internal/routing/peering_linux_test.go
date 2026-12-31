//go:build linux

package routing

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

// A leftover environment variable must never authorize network changes.
func requirePrivateNetwork(t *testing.T) {
	t.Helper()
	parent, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", os.Getppid()))
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || parent == current {
		t.Fatal("network namespace was not isolated")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("expected a fresh network with only the loopback interface")
	}
}

// Two BIRD processes in fresh namespaces exchange documentation prefixes.
// The test never attaches a link to the host network or a physical interface.
func TestIsolatedDualStackPeering(t *testing.T) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires BIRD 2 and Linux namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("EDGE_PARENT_NET") == "" {
		cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0], "-test.run=^TestIsolatedDualStackPeering$", "-test.v")
		cmd.Env = append(os.Environ(), "EDGE_PARENT_NET="+self)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("peering: %v\n%s", err, out)
		}
		return
	}
	if self == os.Getenv("EDGE_PARENT_NET") {
		t.Fatal("expected a private network")
	}
	requirePrivateNetwork(t)
	start := func(args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}
	remote := start("unshare", "--net", "sleep", "55")
	pid := strconv.Itoa(remote.Process.Pid)
	for deadline := time.Now().Add(3 * time.Second); ; {
		ns, err := os.Readlink("/proc/" + pid + "/ns/net")
		if err == nil && ns != self {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second namespace unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	inPeer := []string{"nsenter", "--target", pid, "--net"}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", args[0], err, out)
		}
		return string(out)
	}
	run("ip", "link", "add", "lab0", "type", "veth", "peer", "name", "lab1")
	run("ip", "link", "set", "lab1", "netns", pid)
	for n, ns := range [][]string{nil, inPeer} {
		link := "lab" + strconv.Itoa(n)
		run(append(ns, "ip", "link", "set", "lo", "up")...)
		run(append(ns, "ip", "link", "set", link, "up")...)
		run(append(ns, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/30", n+1), "dev", link)...)
		run(append(ns, "ip", "-6", "addr", "add", fmt.Sprintf("2001:db8:1::%d/64", n+1), "dev", link, "nodad")...)
	}
	local := [2][]netip.Addr{
		{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8:1::1")},
		{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8:1::2")},
	}
	origins := [2][]netip.Prefix{
		{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:100::/48")},
		{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8:200::/48")},
	}
	dir := t.TempDir()
	var speakers [2]BIRDSpeaker
	var remoteBird *exec.Cmd
	for n, ns := range [][]string{nil, inPeer} {
		base := filepath.Join(dir, strconv.Itoa(n))
		speakers[n] = BIRDSpeaker{Binary: "bird", Client: "birdc", Socket: base + ".ctl", ConfigPath: base + ".conf"}
		cfg := Config{RouterID: local[n][0], LocalASN: uint32(64512 + n), FibMode: []string{"full", "filtered"}[n], Origin: origins[n]}
		for family := range 2 {
			cfg.Peers = append(cfg.Peers, Peer{LocalIP: local[n][family], RemoteIP: local[1-n][family], RemoteASN: uint32(64513 - n),
				MaxPrefixes: 10, Multihop: 1, BFD: true, MD5: "fixture-only", Import: origins[1-n][family : family+1], Export: origins[n][family : family+1]})
		}
		raw, err := Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = writePrivate(base+".conf", raw); err != nil {
			t.Fatal(err)
		}
		remoteBird = start(append(ns, "bird", "-f", "-c", base+".conf", "-s", base+".ctl", "-P", base+".pid")...)
	}
	query := func(n int, query string) string {
		return run("birdc", "-s", speakers[n].Socket, query)
	}
	peers := []*artifact.Peer{{Id: randomBytes(16), RemoteIp: local[1][0].AsSlice()}, {Id: randomBytes(16), RemoteIp: local[1][1].AsSlice()}}
	ready := func() bool {
		if speakers[1].Status(ctx) != nil {
			return false
		}
		samples, err := speakers[0].observe(ctx, peers)
		if err != nil || len(samples) != 2 {
			return false
		}
		for _, sample := range samples {
			if sample.State != "established" || sample.AcceptedCount != 1 || sample.ExportedCount != 1 {
				return false
			}
		}
		bfd := query(0, "show bfd sessions")
		return strings.Count(bfd, "Up") >= 2
	}
	for deadline := time.Now().Add(25 * time.Second); !ready(); {
		if time.Now().After(deadline) {
			t.Fatalf("no dual stack convergence:\n%s\n%s", query(0, "show protocols all"), query(0, "show bfd sessions"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	hostPlan := &artifact.RouterPlan{Peers: peers}
	for i, prefix := range origins[0] {
		hostPlan.OriginPrefixes = append(hostPlan.OriginPrefixes, prefix.String())
		hostPlan.HostAddresses = append(hostPlan.HostAddresses, &artifact.HostAddress{Prefix: prefix.String()})
		peers[i].ExportPrefixes = []string{prefix.String()}
	}
	samples, err := speakers[0].observe(ctx, peers)
	if err != nil {
		t.Fatal(err)
	}
	if err = speakers[0].checkExports(ctx, hostPlan, samples); err != nil {
		t.Fatalf("exact IPv4/IPv6 export proof: %v", err)
	}
	for i, family := range []string{"-4", "-6"} {
		if routes := run("ip", family, "route", "show", "exact", origins[1][i].String()); !strings.Contains(routes, origins[1][i].String()) {
			t.Fatalf("missing kernel route %q", routes)
		}
		if routes := run(append(inPeer, "ip", family, "route", "show", "exact", origins[0][i].String())...); routes != "" {
			t.Fatalf("filtered FIB leaked %q", routes)
		}
		if !strings.Contains(query(1, "show route "+origins[0][i].String()), origins[0][i].String()) {
			t.Fatal("filtered RIB missing peer prefix")
		}
	}
	// Stop processing without closing the TCP sockets. BFD should detect
	// the failure before the configured 90-second BGP hold time.
	if err = remoteBird.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		if run("ip", "-4", "route", "show", "exact", origins[1][0].String()) == "" && run("ip", "-6", "route", "show", "exact", origins[1][1].String()) == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("BFD did not withdraw both routes")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
