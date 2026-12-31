//go:build linux

package routing

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
)

const (
	dummyName     = "edgevip0"
	dummyOwner    = "EdgePlatform/host-address-v1"
	ifaProto      = 11 // Linux uapi/linux/if_addr.h
	ownedProtocol = 245
)

var errUnowned = errors.New("network object is not owned by this plan")

func addressDevice(a *artifact.HostAddress, create bool) (netlink.Link, error) {
	name := a.Device
	if a.Mode == "dummy" {
		name = dummyName
	}
	device, err := netlink.LinkByName(name)
	if a.Mode != "dummy" {
		return device, err
	}
	if err != nil {
		if _, ok := err.(netlink.LinkNotFoundError); !ok || !create {
			return nil, err
		}
		device = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Alias: dummyOwner}}
		if err = netlink.LinkAdd(device); err != nil {
			return nil, err
		}
		if err = netlink.LinkSetAlias(device, dummyOwner); err != nil {
			_ = netlink.LinkDel(device)
			return nil, err
		}
	}
	if device.Type() != "dummy" || device.Attrs().Alias != dummyOwner {
		return nil, errUnowned
	}
	if create && device.Attrs().Flags&net.FlagUp == 0 {
		err = netlink.LinkSetUp(device)
	}
	return device, err
}

// Read the Linux address origin attribute directly. netlink.Addr currently
// omits it. A physical NIC without this support is never silently adopted.
func addressMarker(index int, ip netip.Addr, bits int) (bool, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
	req.AddData(nl.NewIfAddrmsg(nl.GetIPFamily(ip.AsSlice())))
	rows, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWADDR)
	if err != nil {
		return false, err
	}
	for _, raw := range rows {
		if len(raw) < unix.SizeofIfAddrmsg {
			return false, errUnowned
		}
		msg := nl.DeserializeIfAddrmsg(raw)
		if int(msg.Index) != index || int(msg.Prefixlen) != bits {
			continue
		}
		attrs, err := nl.ParseRouteAttr(raw[msg.Len():])
		if err != nil {
			return false, err
		}
		var owned, match bool
		for _, attr := range attrs {
			switch attr.Attr.Type {
			case ifaProto:
				owned = len(attr.Value) == 1 && attr.Value[0] == ownedProtocol
			case unix.IFA_ADDRESS, unix.IFA_LOCAL:
				match = match || bytes.Equal(attr.Value, ip.AsSlice())
			}
		}
		if match {
			return owned, nil
		}
	}
	return false, nil
}

func bindingMask(a *artifact.HostAddress) int {
	if a.Mode == "interface" {
		return int(a.MaskBits)
	}
	return netip.MustParseAddr(a.Address).BitLen()
}

func addTaggedAddress(device netlink.Link, ip netip.Addr, bits int) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWADDR, unix.NLM_F_EXCL|unix.NLM_F_CREATE|unix.NLM_F_ACK)
	msg := nl.NewIfAddrmsg(nl.GetIPFamily(ip.AsSlice()))
	msg.Index = uint32(device.Attrs().Index)
	msg.Prefixlen = uint8(bits)
	req.AddData(msg)
	for _, kind := range []int{unix.IFA_LOCAL, unix.IFA_ADDRESS} {
		req.AddData(nl.NewRtAttr(kind, ip.AsSlice()))
	}
	req.AddData(nl.NewRtAttr(ifaProto, []byte{ownedProtocol}))
	// Never let a business address replace an existing connected route.
	req.AddData(nl.NewRtAttr(unix.IFA_FLAGS, nl.Uint32Attr(unix.IFA_F_NOPREFIXROUTE)))
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

func lookupLocal(ip netip.Addr) (*netlink.Addr, error) {
	addrs, err := netlink.AddrList(nil, nl.GetIPFamily(ip.AsSlice()))
	if err != nil {
		return nil, err
	}
	var match *netlink.Addr
	for _, a := range addrs {
		if a.IP.Equal(net.IP(ip.AsSlice())) {
			if match != nil {
				return nil, errUnowned
			}
			match = &a
		}
	}
	return match, nil
}

func verifyOwner(a *artifact.HostAddress, addr *netlink.Addr) (netlink.Link, error) {
	device, err := addressDevice(a, false)
	if err != nil {
		return nil, err
	}
	bits, _ := addr.Mask.Size()
	if addr.LinkIndex != device.Attrs().Index || bits != bindingMask(a) {
		return nil, errUnowned
	}
	if a.Mode != "dummy" {
		ok, err := addressMarker(addr.LinkIndex, netip.MustParseAddr(a.Address), bits)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errUnowned
		}
	}
	return device, nil
}

func forwardingRoute(a *artifact.HostAddress) (*netlink.Route, bool, error) {
	device, err := addressDevice(a, false)
	if err != nil {
		return nil, false, err
	}
	ip := netip.MustParseAddr(a.Address)
	dst := &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(ip.BitLen(), ip.BitLen())}
	route := &netlink.Route{Dst: dst, LinkIndex: device.Attrs().Index, Gw: net.ParseIP(a.NextHop), Protocol: ownedProtocol, Table: unix.RT_TABLE_MAIN}
	routes, err := netlink.RouteListFiltered(nl.GetIPFamily(ip.AsSlice()), route, netlink.RT_FILTER_DST|netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, false, err
	}
	if len(routes) == 0 {
		return route, false, nil
	}
	if len(routes) != 1 || routes[0].Protocol != ownedProtocol || routes[0].LinkIndex != route.LinkIndex || !routes[0].Gw.Equal(route.Gw) {
		return nil, false, errUnowned
	}
	return &routes[0], true, nil
}

func (KernelWireGuard) EnsureAddress(a *artifact.HostAddress, owned bool) (bool, error) {
	ip := netip.MustParseAddr(a.Address)
	existing, err := lookupLocal(ip)
	if err != nil {
		return false, err
	}
	if a.Mode == "existing" {
		if existing == nil {
			return false, errUnowned
		}
		return false, nil
	}
	if existing != nil {
		if !owned || a.Mode == "forward" {
			return false, errUnowned
		}
		_, err = verifyOwner(a, existing)
		return false, err
	}
	if a.Mode == "forward" {
		route, present, err := forwardingRoute(a)
		if err != nil {
			return false, err
		}
		if present {
			if !owned {
				return false, errUnowned
			}
			return false, nil
		}
		via, err := netlink.RouteGet(route.Gw)
		if err != nil || len(via) != 1 || via[0].LinkIndex != route.LinkIndex || len(via[0].Gw) != 0 {
			return false, errUnowned
		}
		if err = netlink.RouteAdd(route); err != nil {
			return false, err
		}
		return true, nil
	}
	device, err := addressDevice(a, true)
	if err != nil {
		return false, err
	}
	bits := bindingMask(a)
	if err = addTaggedAddress(device, ip, bits); err != nil {
		return false, err
	}
	if a.Mode == "interface" {
		ok, err := addressMarker(device.Attrs().Index, ip, bits)
		if err != nil || !ok {
			addr, _ := netlink.ParseAddr(netip.PrefixFrom(ip, bits).String())
			return false, errors.Join(errUnowned, netlink.AddrDel(device, addr))
		}
	}
	return true, nil
}

func (KernelWireGuard) ReleaseAddress(a *artifact.HostAddress) error {
	if a.Mode == "existing" {
		return nil
	}
	if a.Mode == "forward" {
		r, present, err := forwardingRoute(a)
		if err != nil || !present {
			return err
		}
		return netlink.RouteDel(r)
	}
	addr, err := lookupLocal(netip.MustParseAddr(a.Address))
	if err != nil || addr == nil {
		return err
	}
	device, err := verifyOwner(a, addr)
	if err != nil {
		return err
	}
	if err = netlink.AddrDel(device, addr); err != nil {
		return err
	}
	if a.Mode == "dummy" {
		remaining, err := netlink.AddrList(device, netlink.FAMILY_ALL)
		if err == nil && len(remaining) == 0 {
			return netlink.LinkDel(device)
		}
	}
	return nil
}

func (KernelWireGuard) CheckAddress(ctx context.Context, a *artifact.HostAddress) error {
	ip := netip.MustParseAddr(a.Address)
	if a.Mode == "forward" {
		r, present, err := forwardingRoute(a)
		if err != nil || !present {
			return errUnowned
		}
		file := "/proc/sys/net/ipv4/ip_forward"
		if ip.Is6() {
			file = "/proc/sys/net/ipv6/conf/all/forwarding"
		}
		enabled, err := os.ReadFile(file)
		routes, routeErr := netlink.RouteGet(ip.AsSlice())
		if err != nil || strings.TrimSpace(string(enabled)) != "1" || routeErr != nil || len(routes) != 1 ||
			routes[0].LinkIndex != r.LinkIndex || !routes[0].Gw.Equal(r.Gw) {
			return errUnowned
		}
	} else {
		for {
			addr, err := lookupLocal(ip)
			if err != nil || addr == nil || addr.Flags&unix.IFA_F_DADFAILED != 0 {
				return errUnowned
			}
			if a.Mode != "existing" {
				device, err := verifyOwner(a, addr)
				if err != nil || device.Attrs().Flags&net.FlagUp == 0 {
					return errUnowned
				}
			}
			if addr.Flags&unix.IFA_F_TENTATIVE == 0 {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	if a.ProbePort == 0 {
		return nil
	}
	d := net.Dialer{Timeout: 1200 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, uint16(a.ProbePort)).String())
	if err != nil {
		return err
	}
	return conn.Close()
}

func (KernelWireGuard) CheckServiceTunnels(tunnels []*artifact.ServiceTunnel) error {
	if len(tunnels) == 0 {
		return nil
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	for _, t := range tunnels {
		name := serviceName(t)
		link, err := netlink.LinkByName(name)
		if err != nil || !ownedLink(link, serviceOwner) || link.Attrs().Flags&net.FlagUp == 0 {
			return errUnowned
		}
		ip := netip.MustParseAddr(t.PeerIp)
		routes, err := netlink.RouteGet(ip.AsSlice())
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != link.Attrs().Index || len(routes[0].Gw) != 0 {
			return errUnowned
		}
		device, err := client.Device(name)
		if err != nil || len(device.Peers) != 1 || len(device.Peers[0].AllowedIPs) != 1 ||
			device.Peers[0].AllowedIPs[0].String() != netip.PrefixFrom(ip, ip.BitLen()).String() || !bytes.Equal(device.Peers[0].PublicKey[:], t.PeerPublicKey) ||
			!bytes.Equal(device.PublicKey[:], t.LocalPublicKey) || device.ListenPort != int(t.ListenPort) ||
			time.Since(device.Peers[0].LastHandshakeTime) < -10*time.Second ||
			time.Since(device.Peers[0].LastHandshakeTime) > 3*time.Minute {
			return errUnowned
		}
	}
	return nil
}
