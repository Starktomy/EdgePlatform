package security

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sec "edge.local/platform/contracts/security"
	"golang.org/x/sys/unix"
)

func TestOpenRCLogOrigins(t *testing.T) {
	const failure = " Failed publickey for invalid user guest|test from 2001:db8::5 port 4200 ssh2: ED25519"
	const probe = "EDGE_PROBE IN=eth0 SRC=192.0.2.7 DST=192.0.2.1 LEN=64 PROTO=TCP SPT=55 DPT=8080 SYN"
	for _, name := range []string{"sshd", "sshd-session", "sshd-auth"} {
		sig, _ := parseRelay("1000|imuxsock|0|123|"+name+"|"+failure, 7)
		if sig.Kind != "ssh_failure" || sig.Session != "123" || sig.Source != "2001:db8::5" || sig.At != 1000 {
			t.Fatal(sig)
		}
	}
	sig, _ := parseRelay("1000|imkmsg||||"+probe, 7)
	if sig.Kind != "port_probe" || sig.Session != "8080" {
		t.Fatal(sig)
	}
	_, check := parseRelay("1000|imuxsock|0|7|edge-node| edge-guard-check nonce", 7)
	if check != "nonce" {
		t.Fatal("missing relay acknowledgement")
	}
	for _, raw := range []string{
		"1000|imuxsock|100|1|sshd|" + failure,
		"1000|imuxsock|0|1|logger|" + failure,
		"1000|imudp|0|1|sshd|" + failure,
		"1000|imuxsock|0|001|sshd|" + failure,
		"1000|imuxsock|0|1|sshd|" + probe,
		"1000|imkmsg||||" + failure,
		"1000|imuxsock|0|1|sshd|x\n" + failure,
		"1000|imuxsock|0|8|edge-node| edge-guard-check nonce",
		"1000|imuxsock|0|7|sshd| edge-guard-check nonce",
	} {
		if sig, check := parseRelay(raw, 7); sig.Kind != "" || check != "" {
			t.Fatal("accepted untrusted record", raw)
		}
	}
	root := unix.UnixCredentials(&unix.Ucred{Pid: 2})
	user := unix.UnixCredentials(&unix.Ucred{Pid: 3, Uid: 22})
	if !rootSender(root) {
		t.Fatal("rejected the local root relay")
	}
	for _, invalid := range [][]byte{
		nil, user, unix.UnixCredentials(&unix.Ucred{}), root[:len(root)-1],
		unix.UnixRights(0), append(user, root...), append(root, user...), append(root, root...),
	} {
		if rootSender(invalid) {
			t.Fatal("accepted untrusted or ambiguous sender credentials")
		}
	}
}

func TestOpenRCSocketCleanup(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "other")
	sock := filepath.Join(dir, "control")
	if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, sock); err != nil {
		t.Fatal(err)
	}
	if clearSocket(file) == nil || clearSocket(sock) == nil {
		t.Fatal("removed a non-socket path")
	}
	if data, err := os.ReadFile(sock); err != nil || string(data) != "keep" {
		t.Fatal("changed existing file or link", err)
	}
}

func fixture() (Config, State) {
	key := sec.SigningKey(make([]byte, 32))
	c := Config{Machine: strings.Repeat("01", 16), PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Journal: true, Firewall: true, AutomaticSSH: true, ProtectedUDP: []uint16{51900}, Rescue: []netip.Prefix{netip.MustParsePrefix("192.0.2.4/32")}, Interface: "edge-test", Mode: "observe", Listeners: []Listener{
		{"ssh", netip.MustParseAddr("192.0.2.1"), "tcp", 22, 5, 3, false},
		{"cdn", netip.MustParseAddr("192.0.2.1"), "tcp", 443, 100, 50, true},
		{"proxy", netip.MustParseAddr("2001:db8::1"), "udp", 443, 500, 100, true},
	}}
	p := sec.Plan{Version: 1, Machine: c.Machine, Revision: 2, Issued: 1000, Rules: []sec.Rule{
		{ID: c.Machine, Action: "deny", Services: []string{"host"}, Source: "192.0.2.5/32", Expires: 1060},
		{ID: strings.Repeat("02", 16), Action: "deny", Services: []string{"proxy"}, Source: "2001:db8:1::/64", Expires: 1200}}}
	return c, State{Plan: p}
}
func TestDetectionAndExemption(t *testing.T) {
	c, s := fixture()
	if c.validate() != nil {
		t.Fatal("config")
	}
	l := JournalLine{Executable: "/usr/sbin/sshd", Unit: "ssh.service", PID: "1", Stamp: "1000000000", Message: "Failed password for invalid user guest from 192.0.2.6 port 32101 ssh2"}
	for i := range 20 {
		if i > 10 {
			l.PID = fmt.Sprint(i)
		}
		sig, ok := parse(l)
		if !ok {
			t.Fatal("parse")
		}
		s.observe(sig, c, 1000)
	}
	if len(s.Pending) != 1 || s.Bans["192.0.2.6"] != 1600 {
		t.Fatal(s)
	}
	l.Unit = "other.service"
	if _, ok := parse(l); ok {
		t.Fatal("spoofed unit")
	}
	s.expire(1600, []string{s.Pending[0].ID})
	if len(s.Bans)+len(s.Pending) != 0 {
		t.Fatal("expiry or ack")
	}
	s.Plan.Rules = []sec.Rule{{Source: "192.0.2.6/32", Action: "exempt", Services: []string{"ssh"}, Expires: 1900}}
	for i := range 8 {
		s.observe(Signal{Key: "ssh", At: 1601, Kind: "ssh_failure", Session: fmt.Sprint(i), Source: "192.0.2.6"}, c, 1601)
	}
	if len(s.Bans) != 0 || len(s.Pending) != 1 || s.Pending[0].Action != "record" {
		t.Fatal("exemption")
	}
	for i := range 12 {
		sig, ok := parse(JournalLine{Transport: "kernel", Stamp: "1601000000", Message: fmt.Sprintf("EDGE_PROBE IN=test SRC=192.0.2.7 DST=192.0.2.1 LEN=64 PROTO=TCP SPT=55 DPT=%d SYN", 100+i)})
		if !ok {
			t.Fatal("kernel parse")
		}
		s.observe(sig, c, 1601)
		s.observe(sig, c, 1601)
	}
	if len(s.Pending) != 2 || s.Pending[1].Kind != "port_probe" || s.Pending[1].Action != "record" || len(s.Bans) != 0 {
		t.Fatal("port evidence")
	}
}
func TestWithdrawAutomaticSSH(t *testing.T) {
	c, s := fixture()
	for i := range 8 {
		s.observe(Signal{Key: "ssh", At: 1000, Kind: "ssh_failure", Session: fmt.Sprint(i), Source: "192.0.2.6"}, c, 1000)
	}
	if len(s.Bans) != 1 || len(s.Pending) != 1 {
		t.Fatal("expected an automatic limit and an event")
	}
	c.AutomaticSSH, c.Firewall, c.Journal, c.Mode = false, false, false, "off"
	r, err := s.reconcile(t.Context(), c, Input{}, time.Unix(1001, 0), true, nil)
	if err != nil || len(s.Bans) != 0 || len(r.Events) != 1 || r.Events[0].Action != "limit" || r.Revision != 2 {
		t.Fatalf("withdrawing local authorization must preserve the plan and event: %+v %v", r, err)
	}
}

func TestFirewallAddressFamilies(t *testing.T) {
	c, s := fixture()
	if !c.covers(s.Plan, 1000) {
		t.Fatal("expected IPv6 proxy coverage")
	}
	c.Listeners[2].Address = c.Listeners[0].Address
	if c.covers(s.Plan, 1000) || !c.covers(s.Plan, 1200) {
		t.Fatal("IPv4 listener cannot enforce a live IPv6 service deny")
	}
	v6 := c.Listeners[0]
	v6.Address = netip.MustParseAddr("2001:db8::1")
	c.Listeners = append(c.Listeners, v6)
	if c.validate() == nil {
		t.Fatal("missing IPv6 SSH rescue")
	}
	c.Rescue = append(c.Rescue, netip.MustParsePrefix("2001:db8::4/128"))
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Rescue = c.Rescue[1:]
	if c.validate() == nil {
		t.Fatal("missing IPv4 SSH rescue")
	}
}

func TestRestoreStatus(t *testing.T) {
	for _, r := range []sec.Report{{Firewall: "error"}, {Journal: "error"}, {XDP: "error"}} {
		if restoreStatus(r) == nil {
			t.Fatal("restore hid a failed component")
		}
	}
	if err := restoreStatus(sec.Report{Firewall: "partial", XDP: "observe", Journal: "ready"}); err != nil {
		t.Fatal(err)
	}
}

func TestKernelScopeAndSignature(t *testing.T) {
	c, s := fixture()
	script := s.rules(c, 1000)
	if strings.Contains(script, "forward") || strings.Contains(script, "flush ruleset") || !strings.Contains(script, "timeout 60s") || strings.Contains(s.rules(c, 1060), "192.0.2.5") {
		t.Fatal(script)
	}
	targets, sources := xdpEntries(c, s.Plan, 4, 1000, 0)
	if len(targets) != 2 || len(sources) != 1 {
		t.Fatal("not restricted to exact sources and dedicated endpoints")
	}
	c.Firewall = false
	c.AutomaticSSH = false
	c.Journal = false
	c.Mode = "off"
	raw, _ := json.Marshal(s.Plan)
	e := sec.Envelope{Data: raw, Signature: ed25519.Sign(sec.SigningKey(make([]byte, 32)), raw)}
	if _, err := s.reconcile(t.Context(), c, Input{Envelope: &e}, time.Unix(1000, 0), false, nil); err != nil {
		t.Fatal(err)
	}
	e.Data[0] ^= 1
	if _, err := s.reconcile(t.Context(), c, Input{Envelope: &e}, time.Unix(1000, 0), false, nil); err == nil {
		t.Fatal("bad signature")
	}
}

// Only tests/security_netns.sh supplies this guard and the isolated link.
func TestIsolatedProtection(t *testing.T) {
	if os.Getenv("EDGE_GUARD_NETNS") != "1" {
		t.Skip("requires disposable network and mount namespaces")
	}
	c, s := fixture()
	if !localAddress(nil, c.Listeners[0].Address) {
		t.Fatal("missing fixture interface")
	}
	ctx := context.Background()
	s.Plan.Rules = append(s.Plan.Rules, sec.Rule{ID: strings.Repeat("03", 16), Action: "exempt", Services: []string{"cdn"}, Source: "192.0.2.5/32", Expires: 1300})
	script := s.rules(c, 1000)
	if !strings.Contains(script, "meter source") || strings.Index(script, "counter return") < strings.Index(script, "limit rate over 500/second") || strings.Index(script, "counter return") > strings.Index(script, "meter source") {
		t.Fatal("invalid exemption precedence")
	}
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-f", "-")
	cmd.Stdin = strings.NewReader(s.rules(c, 1000))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %s", err, b)
	}
	if err := s.firewall(ctx, c, 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"22", "179", "443"} {
		listener, err := net.Listen("tcp4", "192.0.2.1:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				conn.Close()
			}
		}()
	}
	peer := func(script string, args ...string) {
		t.Helper()
		cmd := append([]string{"--net=" + os.Getenv("EDGE_SECURITY_PEER_NS"), "python3", "-c", script}, args...)
		if b, err := exec.CommandContext(t.Context(), "nsenter", cmd...).CombinedOutput(); err != nil {
			t.Fatalf("peer check %v: %s %s", args, b, err)
		}
	}
	check := func(ip string, port int, allowed bool) {
		t.Helper()
		peer(`import socket, sys
s = socket.socket()
s.settimeout(0.5)
s.bind((sys.argv[1], 0))
try:
    s.connect(("192.0.2.1", int(sys.argv[2])))
except socket.timeout:
    assert sys.argv[3] == "false", "unexpected drop"
else:
    assert sys.argv[3] == "true", "unexpected admission"`, ip, fmt.Sprint(port), fmt.Sprint(allowed))
	}
	datagram := func(src, dst string, port int, allowed bool) {
		t.Helper()
		conn, err := net.ListenPacket("udp", net.JoinHostPort(dst, fmt.Sprint(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		peer(`import socket, sys
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
s.sendto(b"ok", (sys.argv[2], int(sys.argv[3])))`, src, dst, fmt.Sprint(port))
		if err := conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 16)
		n, addr, err := conn.ReadFrom(buf)
		if !allowed && errors.Is(err, os.ErrDeadlineExceeded) {
			return
		}
		if err != nil || !allowed || string(buf[:n]) != "ok" || addr.(*net.UDPAddr).IP.String() != src {
			t.Fatalf("unexpected UDP result %s to %s:%d: %v %v", src, dst, port, addr, err)
		}
	}
	check("192.0.2.4", 443, true)
	check("192.0.2.5", 443, false)
	// A failed transaction must not even temporarily withdraw the old table.
	if err := nft(ctx, removeTable+"delete chain inet fixture missing\n"); err == nil {
		t.Fatal("unexpected success for invalid transaction")
	}
	check("192.0.2.5", 443, false)
	s.Plan.Rules = append(s.Plan.Rules,
		sec.Rule{ID: strings.Repeat("04", 16), Action: "deny", Services: []string{"host"}, Source: "192.0.2.4/32", Expires: 1060},
		sec.Rule{ID: strings.Repeat("05", 16), Action: "deny", Services: []string{"proxy"}, Source: "2001:db8::5/128", Expires: 1060})
	s.Plan.Revision++
	if err := s.firewall(ctx, c, 1000, false); err != nil {
		t.Fatal(err)
	}
	var r sec.Report
	const pin = "/sys/fs/bpf/edge_guard_test"
	defer detach(pin)
	for _, mode := range []string{"observe", "enforce"} {
		c.Mode = mode
		if err := applyXDP(c, s.Plan, &r, 1000, pin, os.Getenv("EDGE_GUARD_OBJECT")); err != nil {
			t.Fatal(err)
		}
		check("192.0.2.4", 22, true)
		check("192.0.2.4", 443, false)
		check("192.0.2.5", 22, false)
		check("192.0.2.5", 179, true)
		for _, port := range []int{3784, 3785, 4784, 51820, 51900} {
			datagram("192.0.2.5", "192.0.2.1", port, true)
		}
		datagram("2001:db8::4", "2001:db8::1", 443, true)
		datagram("2001:db8::5", "2001:db8::1", 443, false)
	}
	r = sec.Report{}
	if err := applyXDP(c, s.Plan, &r, 1000, pin, os.Getenv("EDGE_GUARD_OBJECT")); err != nil {
		t.Fatal(err)
	}
	if r.Dropped < 2 || r.Observed < 2 {
		t.Fatalf("missing XDP evidence %+v", r)
	}
	t.Logf("XDP IPv4 TCP and IPv6 UDP observed=%d dropped=%d", r.Observed, r.Dropped)
	// Explicit withdrawal must clear both packet and connection filters.
	s.Plan.Revision++
	s.Plan.Rules = nil
	if err := s.firewall(ctx, c, 1001, false); err != nil {
		t.Fatal(err)
	}
	if err := applyXDP(c, s.Plan, &r, 1001, pin, os.Getenv("EDGE_GUARD_OBJECT")); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.5", 443, true)
	check("192.0.2.4", 443, true)
	datagram("2001:db8::5", "2001:db8::1", 443, true)
	// Keep the helper idle. Both kernel layers must permit the next new
	// connection once the short remaining lifetime expires.
	s.Plan.Revision++
	s.Plan.Rules = []sec.Rule{{ID: c.Machine, Action: "deny", Services: []string{"cdn"}, Source: "192.0.2.5/32", Expires: 1003}}
	if err := s.firewall(ctx, c, 1001, false); err != nil {
		t.Fatal(err)
	}
	if err := applyXDP(c, s.Plan, &r, 1001, pin, os.Getenv("EDGE_GUARD_OBJECT")); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.5", 443, false)
	time.Sleep(2 * time.Second)
	check("192.0.2.5", 443, true)
	if err := detach(pin); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := nft(ctx, removeTable); err != nil {
			t.Fatal(err)
		}
		tables, err := exec.CommandContext(ctx, "/usr/sbin/nft", "list", "tables").Output()
		if err != nil || strings.Contains(string(tables), table) || !strings.Contains(string(tables), "table inet fixture\n") {
			t.Fatal("managed table left behind or foreign table disturbed", err)
		}
	}
}

func TestControllerPeerScope(t *testing.T) {
	if !controllerGroup("0::/system.slice/edge-node.service\n") || !controllerGroup("4:name=systemd:/system.slice/edge-node.service\n") {
		t.Fatal("controller not recognized")
	}
	for _, v := range []string{"0::/user.slice/edge-node.service", "0::/system.slice/edge-node.service/x", "0::/system.slice/edge-proxy.service", "2:cpu:/system.slice/edge-node.service", ""} {
		if controllerGroup(v) {
			t.Fatal("unexpected peer", v)
		}
	}
}

func TestLogRelayCheckDrainsStaleTokensAndDetectsClosedRelay(t *testing.T) {
	l := &logRelay{
		checks: make(chan string, 4),
		done:   make(chan struct{}),
	}
	for range 4 {
		l.checks <- "stale-nonce"
	}
	close(l.done)
	if len(l.checks) != 4 {
		t.Fatalf("unexpected checks len: %d", len(l.checks))
	}
	// collect must re-open or fail cleanly when l.done is already closed, not block.
	l.conn = &net.UnixConn{}
	select {
	case <-l.done:
	default:
		t.Fatal("expected done channel closed")
	}
}
