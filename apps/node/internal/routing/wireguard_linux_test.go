//go:build linux

package routing

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Run only in an isolated namespace. The parent explicitly unshares the
// network before either BIRD or the kernel backend can touch an interface.
func TestIsolatedKernelWireGuardAndBIRD(t *testing.T) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires Linux network namespace privileges and BIRD 2")
	}
	if os.Getenv("EDGE_ROUTING_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), "unshare", "--net", os.Args[0], "-test.run=^TestIsolatedKernelWireGuardAndBIRD$", "-test.v")
		cmd.Env = append(os.Environ(), "EDGE_ROUTING_CHILD=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated test: %v\n%s", err, output)
		}
		return
	}
	requirePrivateNetwork(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback unavailable")
	}
	var keys [2]wgtypes.Key
	for n := range keys {
		keys[n], err = wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := KernelWireGuard{}
	a := WireGuardLink{Name: "edgewgtest0", PrivateKey: keys[0].String(), PeerPublicKey: keys[1].PublicKey().String(), ListenPort: 51820,
		LocalAddress: netip.MustParsePrefix("10.10.1.1/32"), PeerTunnel: netip.MustParseAddr("10.10.1.2"),
		AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix("10.10.1.2/32")}, Endpoint: netip.MustParseAddrPort("127.0.0.1:51821"), MTU: 1380}
	b := WireGuardLink{Name: "edgewgtest1", PrivateKey: keys[1].String(), PeerPublicKey: keys[0].PublicKey().String(), ListenPort: 51821,
		LocalAddress: netip.MustParsePrefix("10.10.1.2/32"), PeerTunnel: netip.MustParseAddr("10.10.1.1"),
		AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix("10.10.1.1/32")}, Endpoint: netip.MustParseAddrPort("127.0.0.1:51820"), MTU: 1380}
	if err = k.Apply(a); err != nil {
		t.Fatal(err)
	}
	if err = k.Apply(a); err != nil {
		t.Fatalf("reapply: %v", err)
	}
	routes, err := netlink.RouteGet(a.PeerTunnel.AsSlice())
	if err != nil || len(routes) != 1 || routes[0].LinkIndex == lo.Attrs().Index {
		t.Fatalf("missing peer route: %v, %v", routes, err)
	}
	if err = k.Apply(b); err != nil {
		t.Fatal(err)
	}
	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, l := range []WireGuardLink{a, b} {
		deadline := time.Now().Add(12 * time.Second)
		for {
			dev, err := client.Device(l.Name)
			if err != nil || dev.ListenPort != l.ListenPort || len(dev.Peers) != 1 {
				t.Fatalf("wireguard device state: %v", err)
			}
			if !dev.Peers[0].LastHandshakeTime.IsZero() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("no authenticated handshake")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	dir := t.TempDir()
	s := BIRDSpeaker{Binary: "bird", Client: "birdc", ConfigPath: filepath.Join(dir, "edge.conf"), Socket: filepath.Join(dir, "bird.ctl")}
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "none"}
	initial, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "initial.conf")
	if err = os.WriteFile(path, initial, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bird", "-f", "-c", path, "-s", s.Socket, "-P", filepath.Join(dir, "bird.pid"))
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for i := 0; i < 50 && s.Status(t.Context()) != nil; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	cfg.Peers = []Peer{{LocalIP: a.LocalAddress.Addr(), RemoteIP: a.PeerTunnel, RemoteASN: 64513, Multihop: 1, MaxPrefixes: 100, BFD: true}}
	candidate, err := s.Prepare(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Activate(t.Context(), candidate); err != nil {
		t.Fatal(err)
	}
	if err = s.Status(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.observe(t.Context(), []*artifact.Peer{{Id: randomBytes(16), RemoteIp: a.PeerTunnel.AsSlice()}}); err != nil {
		t.Fatal(err)
	}
	for _, l := range []WireGuardLink{a, b} {
		if err = k.Remove(l.Name); err != nil {
			t.Fatal(err)
		}
	}
	a.LocalAddress = netip.MustParsePrefix("fd12:beef::1/128")
	a.PeerTunnel = netip.MustParseAddr("fd12:beef::2")
	a.AllowedPrefixes = []netip.Prefix{netip.PrefixFrom(a.PeerTunnel, 128)}
	for range 2 {
		if err = k.Apply(a); err != nil {
			t.Fatal(err)
		}
		device, err := netlink.LinkByName(a.Name)
		if err != nil {
			t.Fatal(err)
		}
		routes, err = netlink.RouteGet(a.PeerTunnel.AsSlice())
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != device.Attrs().Index || len(routes[0].Gw) > 0 {
			t.Fatal("IPv6 next hop missing", routes, err)
		}
	}
	if err = k.Remove(a.Name); err != nil {
		t.Fatal(err)
	}
	if _, err = netlink.RouteGet(a.PeerTunnel.AsSlice()); err == nil {
		t.Fatal("stale IPv6 route")
	}
	if err = k.Remove("lo"); err == nil {
		t.Fatal("unmanaged device deletion accepted")
	}
}
