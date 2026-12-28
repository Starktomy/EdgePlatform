//go:build linux

package routing

import (
	"fmt"
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type KernelWireGuard struct{}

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
		netlinkLink = &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: link.Name}}
		if err = netlink.LinkAdd(netlinkLink); err != nil {
			return err
		}
	}
	if err = netlink.LinkSetMTU(netlinkLink, link.MTU); err != nil {
		return err
	}
	address, err := netlink.ParseAddr(link.LocalAddress.String())
	if err != nil {
		return err
	}
	if err = netlink.AddrReplace(netlinkLink, address); err != nil {
		return err
	}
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
		PrivateKey: &private, ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey: public, ReplaceAllowedIPs: true, AllowedIPs: allowed,
			Endpoint:                    &net.UDPAddr{IP: net.IP(link.Endpoint.Addr().AsSlice()), Port: int(link.Endpoint.Port())},
			PersistentKeepaliveInterval: &keepalive,
		}},
	})
	if err != nil {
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
	return netlink.LinkDel(link)
}
