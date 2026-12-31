//go:build linux

package routing

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type KernelWireGuard struct{}

const serviceOwner = "EdgePlatform/host-network/service"

const wireGuardOwner = "EdgePlatform/edge-router"

const attachmentOwner = "EdgePlatform/edge-node/attachment"

func ownedLink(link netlink.Link, owner string) bool {
	return link.Type() == "wireguard" && link.Attrs().Alias == owner
}

func tunnelOwner(name string) string {
	if strings.HasPrefix(name, "egs") {
		return serviceOwner
	}
	return wireGuardOwner
}

// Reject a service tunnel that would divert a connected management network,
// another local address or an existing private host route.
func checkServicePath(link WireGuardLink) error {
	index := -1
	if dev, err := netlink.LinkByName(link.Name); err == nil {
		if !ownedLink(dev, serviceOwner) {
			return errUnowned
		}
		index = dev.Attrs().Index
	} else if _, missing := err.(netlink.LinkNotFoundError); !missing {
		return err
	}
	for _, ip := range []netip.Addr{link.LocalAddress.Addr(), link.PeerTunnel} {
		addr, err := lookupLocal(ip)
		if err != nil {
			return err
		}
		if addr != nil {
			if ip == link.PeerTunnel || addr.LinkIndex != index {
				return errUnowned
			}
			continue
		}
		routes, err := netlink.RouteGetWithOptions(ip.AsSlice(), &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil && !errors.Is(err, unix.ENETUNREACH) {
			return err
		}
		for _, route := range routes {
			if route.LinkIndex != index && route.Dst != nil {
				if bits, _ := route.Dst.Mask.Size(); bits != 0 {
					return errUnowned
				}
			}
		}
	}
	return nil
}

func (KernelWireGuard) Apply(link WireGuardLink) error {
	owner := tunnelOwner(link.Name)
	if owner == serviceOwner {
		if err := checkServicePath(link); err != nil {
			return err
		}
	}
	return applyTunnel(link, owner)
}

func applyTunnel(link WireGuardLink, owner string) error {
	private, err := wgtypes.ParseKey(link.PrivateKey)
	if err != nil {
		return fmt.Errorf("invalid WireGuard private key")
	}
	public, err := wgtypes.ParseKey(link.PeerPublicKey)
	if err != nil {
		return fmt.Errorf("invalid WireGuard peer key")
	}
	netlinkLink, err := netlink.LinkByName(link.Name)
	if err != nil {
		if _, ok := err.(netlink.LinkNotFoundError); !ok {
			return err
		}
		netlinkLink = &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: link.Name, Alias: owner}}
		if err = netlink.LinkAdd(netlinkLink); err != nil {
			return err
		}
		if err = netlink.LinkSetAlias(netlinkLink, owner); err != nil {
			_ = netlink.LinkDel(netlinkLink)
			return err
		}
	}
	if !ownedLink(netlinkLink, owner) {
		return fmt.Errorf("interface has a different owner")
	}
	if err = netlink.LinkSetMTU(netlinkLink, link.MTU); err != nil {
		return err
	}
	address, err := netlink.ParseAddr(link.LocalAddress.String())
	if err != nil {
		return err
	}
	// A host address alone creates no route to the other tunnel end.
	address.Peer = &net.IPNet{IP: net.IP(link.PeerTunnel.AsSlice()), Mask: net.CIDRMask(link.PeerTunnel.BitLen(), link.PeerTunnel.BitLen())}
	allowed := make([]net.IPNet, 0, len(link.AllowedPrefixes))
	for _, prefix := range link.AllowedPrefixes {
		mask := net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())
		allowed = append(allowed, net.IPNet{IP: net.IP(prefix.Addr().AsSlice()), Mask: mask})
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	keepalive := 25 * time.Second
	err = client.ConfigureDevice(link.Name, wgtypes.Config{
		PrivateKey: &private, ListenPort: &link.ListenPort, ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey: public, ReplaceAllowedIPs: true, AllowedIPs: allowed,
			Endpoint:                    &net.UDPAddr{IP: net.IP(link.Endpoint.Addr().AsSlice()), Port: int(link.Endpoint.Port())},
			PersistentKeepaliveInterval: &keepalive,
		}},
	})
	if err != nil {
		return err
	}
	if existingAddrs, listErr := netlink.AddrList(netlinkLink, netlink.FAMILY_ALL); listErr == nil {
		for _, existing := range existingAddrs {
			if !existing.Equal(*address) {
				_ = netlink.AddrDel(netlinkLink, &existing)
			}
		}
	}
	if existingRoutes, routeErr := netlink.RouteList(netlinkLink, netlink.FAMILY_V6); routeErr == nil {
		for _, r := range existingRoutes {
			if r.Protocol == netlink.RouteProtocol(unix.RTPROT_STATIC) && r.Dst != nil {
				if !link.PeerTunnel.Is6() || r.Dst.String() != address.Peer.String() {
					_ = netlink.RouteDel(&r)
				}
			}
		}
	}
	if err = netlink.AddrReplace(netlinkLink, address); err != nil {
		return err
	}
	if err = netlink.LinkSetUp(netlinkLink); err != nil || !link.PeerTunnel.Is6() {
		return err
	}
	// IPv6 point-to-point /128 addresses may only install a route to
	// the local address. Never replace a route owned by another interface.
	index := netlinkLink.Attrs().Index
	reachable := func() bool {
		routes, err := netlink.RouteGet(address.Peer.IP)
		return err == nil && len(routes) == 1 && routes[0].LinkIndex == index && len(routes[0].Gw) == 0
	}
	if reachable() {
		return nil
	}
	route := &netlink.Route{LinkIndex: index, Dst: address.Peer, Protocol: unix.RTPROT_STATIC}
	if err = netlink.RouteAdd(route); err != nil {
		return fmt.Errorf("add WireGuard IPv6 peer route: %w", err)
	}
	if !reachable() {
		_ = netlink.RouteDel(route)
		return fmt.Errorf("WireGuard IPv6 peer resolves through another interface")
	}
	return nil
}

func (KernelWireGuard) Remove(name string) error {
	return removeTunnel(name, tunnelOwner(name))
}

func removeTunnel(name, owner string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if _, ok := err.(netlink.LinkNotFoundError); ok {
			return nil
		}
		return err
	}
	if !ownedLink(link, owner) {
		return fmt.Errorf("refusing to remove unmanaged interface")
	}
	return netlink.LinkDel(link)
}

// ObserveFIB reconciles BIRD's reported export count with the routes Linux
// actually installed for the BIRD routing protocol. WireGuard interface routes
// and unrelated host protocols are deliberately excluded.
func (KernelWireGuard) ObserveFIB() (FIBObservation, error) {
	return (KernelWireGuard{}).ObserveFIBContext(context.Background())
}

func (KernelWireGuard) ObserveFIBContext(ctx context.Context) (FIBObservation, error) {
	type prefixKey struct {
		table int
		bits  int
		ip    [16]byte
	}
	var observation FIBObservation
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		// Count as netlink streams the dump. For IPv6 ECMP, Linux emits one
		// RTM_NEWROUTE per nexthop, so deduplicate sibling routes by (Table, Dst).
		if ctx.Err() != nil {
			return FIBObservation{}, ctx.Err()
		}
		var v6Counts map[prefixKey]uint8
		if family == unix.AF_INET6 {
			v6Counts = make(map[prefixKey]uint8)
		}
		err := netlink.RouteListFilteredIter(family,
			&netlink.Route{Protocol: netlink.RouteProtocol(unix.RTPROT_BIRD)}, netlink.RT_FILTER_PROTOCOL,
			func(route netlink.Route) bool {
				if ctx.Err() != nil {
					return false
				}
				if family == unix.AF_INET6 && route.Dst != nil {
					bits, _ := route.Dst.Mask.Size()
					key := prefixKey{table: route.Table, bits: bits}
					copy(key.ip[:], route.Dst.IP.To16())
					prev := v6Counts[key]
					if prev == 0 {
						observation.KernelRoutes++
						if len(route.MultiPath) > 0 {
							observation.MultipathRoutes++
						}
					} else if prev == 1 {
						observation.MultipathRoutes++
					}
					if prev < 2 {
						v6Counts[key] = prev + 1
					}
					return true
				}
				observation.KernelRoutes++
				if len(route.MultiPath) > 0 {
					observation.MultipathRoutes++
				}
				return true
			})
		if ctx.Err() != nil {
			return FIBObservation{}, ctx.Err()
		}
		if err != nil {
			return FIBObservation{}, err
		}
	}
	return observation, nil
}
