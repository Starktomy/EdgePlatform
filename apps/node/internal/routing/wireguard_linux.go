//go:build linux

package routing

import (
	"fmt"
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type KernelWireGuard struct{}

const wireGuardOwner = "EdgePlatform/edge-router"

func ownedLink(link netlink.Link) bool {
	return link.Type() == "wireguard" && link.Attrs().Alias == wireGuardOwner
}

func (KernelWireGuard) Apply(link WireGuardLink) error {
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
		netlinkLink = &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: link.Name, Alias: wireGuardOwner}}
		if err = netlink.LinkAdd(netlinkLink); err != nil {
			return err
		}
		if err = netlink.LinkSetAlias(netlinkLink, wireGuardOwner); err != nil {
			_ = netlink.LinkDel(netlinkLink)
			return err
		}
	}
	if !ownedLink(netlinkLink) {
		return fmt.Errorf("interface is not managed by edge-router")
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
	if err = netlink.AddrReplace(netlinkLink, address); err != nil {
		return err
	}
	return netlink.LinkSetUp(netlinkLink)
}

func (KernelWireGuard) Remove(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		if _, ok := err.(netlink.LinkNotFoundError); ok {
			return nil
		}
		return err
	}
	if !ownedLink(link) {
		return fmt.Errorf("refusing to remove unmanaged interface")
	}
	return netlink.LinkDel(link)
}

// ObserveFIB reconciles BIRD's reported export count with the routes Linux
// actually installed for the BIRD routing protocol. WireGuard interface routes
// and unrelated host protocols are deliberately excluded.
func (KernelWireGuard) ObserveFIB() (FIBObservation, error) {
	var observation FIBObservation
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		// Count as netlink streams the dump. Retaining a Route per prefix here
		// would rebuild an entire Internet FIB on every health probe.
		err := netlink.RouteListFilteredIter(family,
			&netlink.Route{Protocol: netlink.RouteProtocol(unix.RTPROT_BIRD)}, netlink.RT_FILTER_PROTOCOL,
			func(route netlink.Route) bool {
				observation.KernelRoutes++
				if len(route.MultiPath) > 0 {
					observation.MultipathRoutes++
				}
				return true
			})
		if err != nil {
			return FIBObservation{}, err
		}
	}
	return observation, nil
}
