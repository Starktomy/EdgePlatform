//go:build linux

package routing

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Three BIRD speakers run in fresh namespaces. Two peers originate the same
// prefix and the central speaker must export both equal-cost next hops to the
// Linux kernel while reporting the actual FIB count.
func TestIsolatedLinuxECMPKernelFIB(t *testing.T) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires BIRD 2 and Linux namespaces")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	namespaces, start, _ := isolatedBridge(t, ctx, 2)
	if namespaces == nil {
		return
	}
	dir := t.TempDir()
	origin := netip.MustParsePrefix("198.51.100.0/24")
	invalid := netip.MustParsePrefix("203.0.113.0/24")
	rtr := startTestRTRServer(t, []testROA{
		{prefix: [4]byte{198, 51, 100, 0}, prefixLen: 24, maxLen: 24, asn: 64513},
		{prefix: [4]byte{198, 51, 100, 0}, prefixLen: 24, maxLen: 24, asn: 64514},
		{prefix: [4]byte{203, 0, 113, 0}, prefixLen: 24, maxLen: 24, asn: 64515},
	})
	root := BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: filepath.Join(dir, "root.conf"), Socket: filepath.Join(dir, "root.ctl")}
	rootConfig := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "full",
		ECMP: true, ECMPMax: 4, RPKI: []netip.AddrPort{rtr}}
	for index := range namespaces {
		imported := []netip.Prefix{origin}
		if index == 0 {
			imported = append(imported, invalid)
		}
		rootConfig.Peers = append(rootConfig.Peers, Peer{
			LocalIP: netip.MustParseAddr("192.0.2.1"), RemoteIP: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", index+2)),
			RemoteASN: uint32(64513 + index), MaxPrefixes: 100, Multihop: 1, Import: imported,
		})
	}
	raw, err := Render(rootConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err = writePrivate(root.ConfigPath, raw); err != nil {
		t.Fatal(err)
	}
	rootBird := start("bird", "-f", "-c", root.ConfigPath, "-s", root.Socket, "-P", filepath.Join(dir, "root.pid"))
	_ = rootBird
	children := make([]BIRDSpeaker, len(namespaces))
	for index, namespace := range namespaces {
		base := filepath.Join(dir, "peer"+strconv.Itoa(index))
		children[index] = BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: base + ".conf", Socket: base + ".ctl"}
		originated := []netip.Prefix{origin}
		if index == 0 {
			originated = append(originated, invalid)
		}
		cfg := Config{RouterID: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", index+2)), LocalASN: uint32(64513 + index), FibMode: "none", Origin: originated,
			Peers: []Peer{{LocalIP: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", index+2)), RemoteIP: netip.MustParseAddr("192.0.2.1"),
				RemoteASN: 64512, MaxPrefixes: 100, Multihop: 1, Export: originated}}}
		raw, err = Render(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err = writePrivate(children[index].ConfigPath, raw); err != nil {
			t.Fatal(err)
		}
		start(append(namespace, "bird", "-f", "-c", children[index].ConfigPath, "-s", children[index].Socket, "-P", base+".pid")...)
	}
	deadline := time.Now().Add(35 * time.Second)
	for {
		route, _ := exec.CommandContext(ctx, "ip", "-4", "route", "show", "exact", origin.String()).CombinedOutput()
		roa, _ := exec.CommandContext(ctx, "birdc", "-s", root.Socket, "show route table edge_roa4 all").CombinedOutput()
		if strings.Count(string(route), "via 192.0.2.") == 2 && strings.Contains(string(roa), origin.String()) && strings.Contains(string(roa), invalid.String()) {
			break
		}
		if time.Now().After(deadline) {
			status, _ := exec.CommandContext(ctx, "birdc", "-s", root.Socket, "show protocols all").CombinedOutput()
			t.Fatalf("ECMP route did not converge: %s\n%s", route, status)
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(time.Second)
	if route, err := exec.CommandContext(ctx, "ip", "-4", "route", "show", "exact", invalid.String()).CombinedOutput(); err == nil && strings.TrimSpace(string(route)) != "" {
		t.Fatalf("RPKI-invalid route reached the kernel: %s", route)
	}
	invalidRIB, _ := exec.CommandContext(ctx, "birdc", "-s", root.Socket, "show route exact", invalid.String()).CombinedOutput()
	if strings.Contains(string(invalidRIB), invalid.String()) {
		t.Fatalf("RPKI-invalid route remained in the BIRD RIB: %s", invalidRIB)
	}
	observation, err := (KernelWireGuard{}).ObserveFIB()
	if err != nil {
		t.Fatal(err)
	}
	if observation.KernelRoutes != 1 || observation.MultipathRoutes != 1 {
		t.Fatalf("kernel FIB observation = %+v", observation)
	}
}

// Build a private LAN shared by the parent test and peerCount additional
// isolated network namespaces. The outer test never touches host interfaces.
func isolatedBridge(t *testing.T, ctx context.Context, peerCount int) ([][]string, func(...string) *exec.Cmd, func(...string) string) {
	t.Helper()
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("EDGE_PARENT_NET") == "" {
		cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), "EDGE_PARENT_NET="+self)
		if output, runErr := cmd.CombinedOutput(); runErr != nil {
			t.Fatalf("routing namespace test: %v\n%s", runErr, output)
		}
		return nil, nil, nil
	}
	if self == os.Getenv("EDGE_PARENT_NET") {
		t.Fatal("expected a private network")
	}
	requirePrivateNetwork(t)
	start := func(args ...string) *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.Stderr = os.Stderr
		if runErr := cmd.Start(); runErr != nil {
			t.Fatal(runErr)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}
	run := func(args ...string) string {
		t.Helper()
		output, runErr := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if runErr != nil {
			t.Fatalf("%s: %v %s", args[0], runErr, output)
		}
		return string(output)
	}
	run("ip", "link", "set", "lo", "up")
	var peers []*exec.Cmd
	var namespaces [][]string
	for index := 0; index < peerCount; index++ {
		peer := start("unshare", "--net", "sleep", "80")
		peers = append(peers, peer)
		pid := strconv.Itoa(peer.Process.Pid)
		for deadline := time.Now().Add(3 * time.Second); ; {
			ns, readErr := os.Readlink("/proc/" + pid + "/ns/net")
			if readErr == nil && ns != self {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("peer namespace unavailable")
			}
			time.Sleep(10 * time.Millisecond)
		}
		namespaces = append(namespaces, []string{"nsenter", "--target", pid, "--net"})
	}
	run("ip", "link", "add", "edge-br0", "type", "bridge")
	run("ip", "link", "set", "edge-br0", "up")
	for index, prefix := range namespaces {
		hostLink, peerLink := "edge-h"+strconv.Itoa(index), "edge-p"+strconv.Itoa(index)
		run("ip", "link", "add", hostLink, "type", "veth", "peer", "name", peerLink)
		run("ip", "link", "set", peerLink, "netns", strconv.Itoa(peers[index].Process.Pid))
		run("ip", "link", "set", hostLink, "master", "edge-br0")
		run("ip", "link", "set", hostLink, "up")
		run(append(prefix, "ip", "link", "set", "lo", "up")...)
		run(append(prefix, "ip", "link", "set", peerLink, "up")...)
		run(append(prefix, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", index+2), "dev", peerLink)...)
	}
	run("ip", "addr", "add", "192.0.2.1/24", "dev", "edge-br0")
	return namespaces, start, run
}
