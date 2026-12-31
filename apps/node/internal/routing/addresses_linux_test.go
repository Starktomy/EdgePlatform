//go:build linux

package routing

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestIsolatedHostAddressDelivery(t *testing.T) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	if os.Getenv("EDGE_TEST_VIP_CHILD") == "" {
		cmd := exec.CommandContext(ctx, "unshare", "--net", os.Args[0], "-test.run=^TestIsolatedHostAddressDelivery$", "-test.v")
		cmd.Env = append(os.Environ(), "EDGE_TEST_VIP_CHILD=1")
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("netns: %v %s", err, raw)
		}
		return
	}
	requirePrivateNetwork(t)
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	k := KernelWireGuard{}
	for _, a := range []*artifact.HostAddress{
		{Address: "12.34.56.10", Mode: "dummy"}, {Address: "2a01:abcd:1234::2", Mode: "dummy"},
		{Address: "12.34.56.11", Device: "lo", Mode: "interface", MaskBits: 32},
		{Address: "2a01:abcd:1234::3", Device: "lo", Mode: "interface", MaskBits: 128},
	} {
		if made, err := k.EnsureAddress(a, false); err != nil || !made {
			t.Fatal("create", a, made, err)
		}
		if err := k.CheckAddress(ctx, a); err != nil {
			t.Fatal("check", a, err)
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(a.Address, "0"))
		if err != nil {
			t.Fatal(err)
		}
		a.ProbePort = uint32(listener.Addr().(*net.TCPAddr).Port)
		probeErr := k.CheckAddress(ctx, a)
		_ = listener.Close()
		if probeErr != nil {
			t.Fatal("probe", probeErr)
		}
		if _, err = k.EnsureAddress(a, false); err == nil {
			t.Fatal("unclaimed collision ignored")
		}
		if made, err := k.EnsureAddress(a, true); err != nil || made {
			t.Fatal("reconcile", made, err)
		}
		if err := k.ReleaseAddress(a); err != nil {
			t.Fatal("release", a, err)
		}
		if present, err := lookupLocal(netip.MustParseAddr(a.Address)); present != nil || err != nil {
			t.Fatal("address retained", a, err)
		}
	}
	manual, _ := netlink.ParseAddr("12.34.56.11/32")
	if err := netlink.AddrAdd(lo, manual); err != nil {
		t.Fatal(err)
	}
	addr := &artifact.HostAddress{Address: "12.34.56.11", Mode: "interface", Device: "lo", MaskBits: 32}
	if err := k.ReleaseAddress(addr); err == nil {
		t.Fatal("removed an operator-owned address")
	}
	if found, err := lookupLocal(netip.MustParseAddr(addr.Address)); err != nil || found == nil {
		t.Fatal("operator address lost")
	}

	underlay := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "testgateway0"}}
	if err = netlink.LinkAdd(underlay); err != nil {
		t.Fatal(err)
	}
	underlayAddr, _ := netlink.ParseAddr("10.78.0.1/24")
	if err = netlink.AddrAdd(underlay, underlayAddr); err != nil {
		t.Fatal(err)
	}
	if err = netlink.LinkSetUp(underlay); err != nil {
		t.Fatal(err)
	}
	gateway := &artifact.HostAddress{Address: "12.34.56.101", Mode: "forward", Device: "testgateway0", NextHop: "10.78.0.2"}
	if made, err := k.EnsureAddress(gateway, false); err != nil || !made {
		t.Fatal("gateway setup", err)
	}
	if _, err = k.EnsureAddress(gateway, false); err == nil {
		t.Fatal("implicit route takeover")
	}
	if _, err = k.EnsureAddress(gateway, true); err != nil {
		t.Fatal("gateway restore", err)
	}
	if err = k.ReleaseAddress(gateway); err != nil {
		t.Fatal("gateway release", err)
	}
	gateway.NextHop = "10.79.0.2"
	if _, err = k.EnsureAddress(gateway, false); err == nil {
		t.Fatal("non-direct gateway accepted")
	}
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	link := WireGuardLink{Name: "egs123456789abc", LocalAddress: netip.MustParsePrefix("10.80.0.1/32"), PeerTunnel: netip.MustParseAddr("10.78.0.2"), PrivateKey: private.String(), PeerPublicKey: peer.PublicKey().String(),
		MTU: 1400, ListenPort: 51821, Endpoint: netip.MustParseAddrPort("10.78.0.2:51820"), AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix("10.80.0.2/32")}}
	if err = k.Apply(link); err == nil {
		t.Fatal("shadowed underlay")
	}
	link.PeerTunnel = netip.MustParseAddr("10.80.0.2")
	for range 2 {
		if err = k.Apply(link); err != nil {
			t.Fatal("apply attachment", err)
		}
	}
	if err = removeTunnel(link.Name, wireGuardOwner); err == nil {
		t.Fatal("backbone took over attachment")
	}
	if err = k.Remove(link.Name); err != nil {
		t.Fatal(err)
	}
}
