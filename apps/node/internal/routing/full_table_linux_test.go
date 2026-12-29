//go:build linux

package routing

import (
	"bufio"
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

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

// TestIsolatedFullTableRIBAndFIB is an opt-in capacity test. It feeds unique
// IPv4 /32 routes over a real BGP session, verifies BIRD's RIB export count
// against the Linux FIB, and records convergence time and process RSS.
func TestIsolatedFullTableRIBAndFIB(t *testing.T) {
	countText := os.Getenv("EDGE_ROUTING_FULL_TABLE_COUNT")
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" || countText == "" {
		t.Skip("set EDGE_ROUTING_NETNS_TEST=1 and EDGE_ROUTING_FULL_TABLE_COUNT to run the BGP full-table capacity test")
	}
	count, err := strconv.Atoi(countText)
	if err != nil || count < 1000 || count > 1_000_000 {
		t.Fatal("EDGE_ROUTING_FULL_TABLE_COUNT must be between 1000 and 1000000")
	}
	timeout := 2*time.Minute + time.Duration(count)*time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("EDGE_PARENT_NET") == "" {
		cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0], "-test.run=^TestIsolatedFullTableRIBAndFIB$", "-test.v")
		cmd.Env = append(os.Environ(), "EDGE_PARENT_NET="+self)
		output, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("full-table namespace test: %v\n%s", runErr, output)
		}
		t.Log(strings.TrimSpace(string(output)))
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
		if runErr := cmd.Start(); runErr != nil {
			t.Fatal(runErr)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd
	}
	run := func(args ...string) {
		t.Helper()
		if output, runErr := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput(); runErr != nil {
			t.Fatalf("%s: %v %s", args[0], runErr, output)
		}
	}
	remote := start("unshare", "--net", "sleep", "infinity")
	pid := strconv.Itoa(remote.Process.Pid)
	remoteNet := []string{"nsenter", "--target", pid, "--net"}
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
	run("ip", "link", "set", "lo", "up")
	run("ip", "link", "add", "feed0", "type", "veth", "peer", "name", "feed1")
	run("ip", "link", "set", "feed1", "netns", pid)
	run("ip", "link", "set", "feed0", "up")
	run("ip", "addr", "add", "192.0.2.1/30", "dev", "feed0")
	run(append(remoteNet, "ip", "link", "set", "lo", "up")...)
	run(append(remoteNet, "ip", "link", "set", "feed1", "up")...)
	run(append(remoteNet, "ip", "addr", "add", "192.0.2.2/30", "dev", "feed1")...)

	dir := t.TempDir()
	peerBase := filepath.Join(dir, "feed")
	if err := writeFullTableFeed(peerBase+".conf", count); err != nil {
		t.Fatal(err)
	}
	feedBird := start(append(remoteNet, "bird", "-f", "-c", peerBase+".conf", "-s", peerBase+".ctl", "-P", peerBase+".pid")...)
	speaker := BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: filepath.Join(dir, "receiver.conf"), Socket: filepath.Join(dir, "receiver.ctl")}
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "full", ECMP: true, ECMPMax: 8,
		Peers: []Peer{{LocalIP: netip.MustParseAddr("192.0.2.1"), RemoteIP: netip.MustParseAddr("192.0.2.2"), RemoteASN: 64513,
			MaxPrefixes: uint64(count + 100), Multihop: 1, ImportFullTable: true}}}
	rendered, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = writePrivate(speaker.ConfigPath, rendered); err != nil {
		t.Fatal(err)
	}
	receiver := start("bird", "-f", "-c", speaker.ConfigPath, "-s", speaker.Socket, "-P", filepath.Join(dir, "receiver.pid"))
	began := time.Now()
	peerID := randomBytes(16)
	var observation FIBObservation
	for {
		samples, _, observeErr := speaker.observeWithKernel(ctx, []*artifact.Peer{{Id: peerID, RemoteIp: []byte{192, 0, 2, 2}}})
		if observeErr == nil && len(samples) == 1 && samples[0].State == "established" && samples[0].KernelExportedCount == uint64(count) {
			observation, observeErr = (KernelWireGuard{}).ObserveFIB()
			if observeErr == nil && observation.KernelRoutes == uint64(count) {
				elapsed := time.Since(began)
				receiverRSS := processRSS(receiver.Process.Pid)
				feedRSS := processRSS(feedBird.Process.Pid)
				t.Logf("full-table count=%d convergence=%s receiver_rss=%dMiB feed_rss=%dMiB kernel_fib=%d multipath=%d",
					count, elapsed.Round(time.Millisecond), receiverRSS>>20, feedRSS>>20, observation.KernelRoutes, observation.MultipathRoutes)
				return
			}
		}
		if ctx.Err() != nil {
			status, _ := exec.CommandContext(context.Background(), "birdc", "-s", speaker.Socket, "show protocols all").CombinedOutput()
			t.Fatalf("full table did not converge: %v\n%s", ctx.Err(), status)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func writeFullTableFeed(path string, count int) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	writer := bufio.NewWriterSize(file, 1<<20)
	fail := func(writeErr error) error {
		_ = file.Close()
		return writeErr
	}
	for _, line := range []string{
		"log stderr { error, fatal };", "router id 192.0.2.2;", "protocol device {}",
		"protocol static edge_feed {", "  ipv4;",
	} {
		if _, err = fmt.Fprintln(writer, line); err != nil {
			return fail(err)
		}
	}
	for index := 0; index < count; index++ {
		a, b, c := byte(index>>16), byte(index>>8), byte(index)
		if _, err = fmt.Fprintf(writer, "  route 10.%d.%d.%d/32 via 192.0.2.1;\n", a, b, c); err != nil {
			return fail(err)
		}
	}
	for _, line := range []string{
		"}", "protocol bgp edge_feed_peer {", "  local 192.0.2.2 as 64513;", "  neighbor 192.0.2.1 as 64512;",
		"  direct;", "  hold time 90;", "  ipv4 {", "    import none;", "    export where source = RTS_STATIC;",
		"    next hop self;",
		"  };", "}",
	} {
		if _, err = fmt.Fprintln(writer, line); err != nil {
			return fail(err)
		}
	}
	if err = writer.Flush(); err != nil {
		return fail(err)
	}
	return file.Close()
}

func processRSS(pid int) uint64 {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			value, _ := strconv.ParseUint(fields[1], 10, 64)
			return value << 10
		}
	}
	return 0
}
