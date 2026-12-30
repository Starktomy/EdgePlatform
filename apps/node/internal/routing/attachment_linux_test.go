//go:build linux

package routing

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func attachmentExample(t *testing.T) (AttachmentGrant, map[[16]byte]wgtypes.Key, []wgtypes.Key) {
	t.Helper()
	grant := AttachmentGrant{Machine: [16]byte{1}, Revision: 42, Service: netip.MustParseAddr("10.230.0.1"), Protected: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	secrets := map[[16]byte]wgtypes.Key{}
	var remote []wgtypes.Key
	for i := range 2 {
		id := [16]byte{15: byte(i + 2)}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		private, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		remote = append(remote, key)
		secrets[id] = private
		grant.Gateways = append(grant.Gateways, GatewayPath{Gateway: id, Local: netip.MustParseAddr(fmt.Sprintf("10.228.%d.1", i)), Peer: netip.MustParseAddr(fmt.Sprintf("10.228.%d.2", i)), Endpoint: netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:51820", i+2)), ListenPort: uint16(51001 + i), PublicKey: key.PublicKey(), MTU: 1380})
	}
	return grant, secrets, remote
}

func ipv6Grant(g *AttachmentGrant) {
	g.Service = netip.MustParseAddr("fdab::123")
	for i := range g.Gateways {
		g.Gateways[i].Local = netip.MustParseAddr(fmt.Sprintf("fdab:%d::1", i+1))
		g.Gateways[i].Peer = netip.MustParseAddr(fmt.Sprintf("fdab:%d::2", i+1))
	}
}

func TestAttachmentHostScopeAndGatewayOrder(t *testing.T) {
	g, keys, _ := attachmentExample(t)
	ipv6Grant(&g)
	paths, err := CompileAttachment(g.Machine, g, keys)
	if err != nil || len(paths) != 2 || paths[0].Service.Bits() != 128 || paths[0].Tunnel.Name == paths[1].Tunnel.Name {
		t.Fatalf("invalid IPv6 paths: %v", err)
	}
	for _, p := range paths {
		if len(p.Tunnel.AllowedPrefixes) != 2 || p.Tunnel.AllowedPrefixes[1] != p.Service || p.Tunnel.AllowedPrefixes[0].Bits() != 128 {
			t.Fatal("unexpected destination")
		}
	}
	now := time.Now()
	if _, ok := SelectAttachment(paths, nil, now, time.Minute); ok {
		t.Fatal("selected unavailable path")
	}
	health := map[[16]byte]GatewayHealth{}
	for _, p := range paths {
		health[p.Gateway] = GatewayHealth{Revision: g.Revision, Service: g.Service, Observed: now, Ready: true}
	}
	if p, ok := SelectAttachment(paths, health, now, time.Minute); !ok || p.Gateway != paths[0].Gateway {
		t.Fatal("gateway priority lost")
	}
	for _, mutate := range []func(*GatewayHealth){
		func(h *GatewayHealth) { h.Ready = false },
		func(h *GatewayHealth) { h.Observed = now.Add(-time.Minute) },
		func(h *GatewayHealth) { h.Observed = now.Add(time.Second) },
		func(h *GatewayHealth) { h.Revision-- },
		func(h *GatewayHealth) { h.Service = h.Service.Next() },
	} {
		h := health[paths[1].Gateway]
		mutate(&h)
		health[paths[0].Gateway] = h
		if p, ok := SelectAttachment(paths, health, now, time.Minute); !ok || p.Gateway != paths[1].Gateway {
			t.Fatal("selected primary with invalid evidence")
		}
	}
	if _, ok := SelectAttachment(paths, health, now.Add(time.Minute), time.Minute); ok {
		t.Fatal("selected an expired observation")
	}
	for index, bad := range []func(*AttachmentGrant){
		func(g *AttachmentGrant) { g.Machine = [16]byte{5} },
		func(g *AttachmentGrant) { g.Revision = 0 },
		func(g *AttachmentGrant) { ipv6Grant(g); g.Service = netip.MustParseAddr("fd00:ec2::254") },
		func(g *AttachmentGrant) { g.Service = netip.MustParseAddr("169.254.169.254") },
		func(g *AttachmentGrant) { g.Protected = append(g.Protected, g.Service) },
		func(g *AttachmentGrant) { g.Gateways[1].Endpoint = netip.AddrPortFrom(g.Gateways[0].Peer, 51820) },
		func(g *AttachmentGrant) { g.Gateways[1].Endpoint = g.Gateways[0].Endpoint },
		func(g *AttachmentGrant) { g.Gateways[1].Gateway = g.Gateways[0].Gateway },
		func(g *AttachmentGrant) { g.Gateways[1].ListenPort = g.Gateways[0].ListenPort },
		func(g *AttachmentGrant) { g.Gateways[1].PublicKey = g.Gateways[0].PublicKey },
		func(g *AttachmentGrant) { g.Gateways[1].Local = g.Gateways[0].Local },
		func(g *AttachmentGrant) { g.Gateways[1].Peer = g.Service },
		func(g *AttachmentGrant) { g.Gateways[1].MTU = 1000 },
	} {
		grant, priv, _ := attachmentExample(t)
		machine := grant.Machine
		bad(&grant)
		if _, err := CompileAttachment(machine, grant, priv); err == nil {
			t.Fatalf("accepted case %d", index)
		}
	}
}

// The locked thread only configures the peer's private network and opens a
// UDP socket. Restore the leaf namespace before starting any test traffic.
func gatewaySocket(t *testing.T, pid string, link WireGuardLink, service netip.Addr) *net.UDPConn {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	here, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer here.Close()
	target, err := os.Open("/proc/" + pid + "/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err = unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setns(int(here.Fd()), unix.CLONE_NEWNET); err != nil {
			panic(err)
		}
	}()
	if err = (KernelWireGuard{}).Apply(link); err != nil {
		t.Fatal(err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr(netip.PrefixFrom(service, service.BitLen()).String())
	if err != nil {
		t.Fatal(err)
	}
	// Each gateway has its own loopback. The listener binds immediately,
	// before Linux can finish asynchronous IPv6 address activation.
	if service.Is6() {
		addr.Flags |= unix.IFA_F_NODAD
	}
	if err = netlink.AddrAdd(lo, addr); err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: service.AsSlice(), Port: 6060})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

// Both gateways serve one private IP. The leaf uses no routing daemon.
// A permanent unreachable host route prevents escaping to a default route.
func TestIsolatedAttachmentFailoverIPv4(t *testing.T) { verifyAttachmentFailover(t, false) }
func TestIsolatedAttachmentFailoverIPv6(t *testing.T) { verifyAttachmentFailover(t, true) }

func verifyAttachmentFailover(t *testing.T, ipv6 bool) {
	if os.Getenv("EDGE_ROUTING_NETNS_TEST") != "1" {
		t.Skip("requires Linux network namespaces and kernel WireGuard")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	ns, _, run := isolatedBridge(t, ctx, 2)
	if ns == nil {
		return
	}
	grant, keys, remotes := attachmentExample(t)
	if ipv6 {
		ipv6Grant(&grant)
	}
	paths, err := CompileAttachment(grant.Machine, grant, keys)
	if err != nil {
		t.Fatal(err)
	}
	service := grant.Service
	run("ip", "route", "add", "unreachable", paths[0].Service.String(), "metric", "900")
	if ipv6 {
		run("ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "edge-br0", "nodad")
		run("ip", "-6", "route", "add", "default", "via", "2001:db8::fe")
	} else {
		run("ip", "route", "add", "default", "via", "192.0.2.254")
	}
	for i, path := range paths {
		link := path.Tunnel
		if err := applyTunnel(link, attachmentOwner); err != nil {
			t.Fatal(err)
		}
		if (KernelWireGuard{}).Remove(link.Name) == nil {
			t.Fatal("router removed leaf interface")
		}
		peer := WireGuardLink{
			Name: "edgeuplink", PrivateKey: remotes[i].String(), PeerPublicKey: keys[path.Gateway].PublicKey().String(), ListenPort: 51820,
			LocalAddress: netip.PrefixFrom(link.PeerTunnel, service.BitLen()), PeerTunnel: link.LocalAddress.Addr(), MTU: 1380,
			Endpoint: netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(link.ListenPort)), AllowedPrefixes: []netip.Prefix{link.LocalAddress},
		}
		sock := gatewaySocket(t, ns[i][2], peer, service)
		go func(i int) {
			var buffer [32]byte
			for {
				n, src, err := sock.ReadFromUDP(buffer[:])
				if err != nil {
					return
				}
				if n == 1 && buffer[0] == '?' {
					_, _ = sock.WriteToUDP([]byte{byte(i)}, src)
				}
			}
		}(i)
		run("ip", "route", "add", path.Service.String(), "dev", link.Name, "metric", fmt.Sprint(path.Metric))
	}
	// Verify real data in both directions, including source selection and
	// the unchanged physical route to each tunnel's outer endpoint.
	try := func(i int) {
		t.Helper()
		for end := time.Now().Add(8 * time.Second); ; {
			c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: service.AsSlice(), Port: 6060})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			var reply [8]byte
			_, err = c.Write([]byte{'?'})
			n, recvErr := c.Read(reply[:])
			_ = c.Close()
			if err == nil && recvErr == nil && n == 1 && reply[0] == byte(i) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("gateway %d: write %v read %v, got %v", i, err, recvErr, reply[:n])
			}
		}
	}
	try(0)
	if err = removeTunnel(paths[0].Tunnel.Name, attachmentOwner); err != nil {
		t.Fatal(err)
	}
	try(1)
	if err = removeTunnel(paths[1].Tunnel.Name, attachmentOwner); err != nil {
		t.Fatal(err)
	}
	if _, err := netlink.RouteGet(service.AsSlice()); err == nil {
		t.Fatal("service fell through to the default route")
	}
	if routes, err := netlink.RouteGet(service.Next().AsSlice()); err != nil || len(routes) != 1 || len(routes[0].Gw) == 0 {
		t.Fatal("unrelated default route was lost")
	}
	for _, gw := range grant.Gateways {
		routes, err := netlink.RouteGet(gw.Endpoint.Addr().AsSlice())
		if err != nil || len(routes) != 1 || len(routes[0].Gw) > 0 {
			t.Fatal("outer gateway route changed")
		}
	}
}
