//go:build linux

package routing

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// AttachmentGrant is the local input after machine identity, plan signatures,
// generation and expiry have been verified. It is not a wire message.
type AttachmentGrant struct {
	Machine   [16]byte
	Revision  uint64
	Service   netip.Addr
	Protected []netip.Addr
	Gateways  []GatewayPath
}

// A separate point-to-point device per path avoids duplicate cryptokey
// routes on one device. Order is significant, first gateway preferred.
type GatewayPath struct {
	Gateway     [16]byte
	Local, Peer netip.Addr
	Endpoint    netip.AddrPort
	ListenPort  uint16
	PublicKey   wgtypes.Key
	MTU         int
}

type AttachmentPath struct {
	Gateway  [16]byte
	Revision uint64
	Tunnel   WireGuardLink
	Service  netip.Prefix
	Metric   int
}

// CompileAttachment handles private host destinations only. It cannot
// create a default route or pass caller-provided AllowedIPs to the kernel.
func CompileAttachment(machine [16]byte, grant AttachmentGrant, keys map[[16]byte]wgtypes.Key) ([]AttachmentPath, error) {
	empty := [16]byte{}
	if machine == empty || machine != grant.Machine || grant.Revision == 0 || len(grant.Gateways) < 1 || len(grant.Gateways) > 8 || len(grant.Protected) == 0 {
		return nil, fmt.Errorf("incomplete gateway authorization")
	}
	// ULA space includes the IPv6 instance metadata endpoint. Exclude it
	// even if an incomplete protected-address inventory reaches the node.
	metadata := netip.MustParseAddr("fd00:ec2::254")
	used := map[netip.Addr]bool{metadata: true}
	for _, a := range grant.Protected {
		if !a.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return nil, fmt.Errorf("invalid protected address")
		}
		used[a] = true
	}
	endpoints := make(map[netip.AddrPort]bool)
	for _, gw := range grant.Gateways {
		a := gw.Endpoint.Addr()
		if a.Is4In6() || a.Zone() != "" || !a.IsGlobalUnicast() || a == metadata || gw.Endpoint.Port() == 0 || endpoints[gw.Endpoint] {
			return nil, fmt.Errorf("invalid outer endpoint")
		}
		endpoints[gw.Endpoint] = true
		used[a] = true
	}
	claim := func(a netip.Addr) bool {
		if used[a] || !a.IsPrivate() || a.Is4In6() || a.Zone() != "" || a.BitLen() != grant.Service.BitLen() {
			return false
		}
		used[a] = true
		return true
	}
	if !claim(grant.Service) {
		return nil, fmt.Errorf("service conflicts with protected addresses")
	}
	host := func(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }
	names := map[string]bool{}
	ports := map[uint16]bool{}
	identities := map[[16]byte]bool{}
	seenKeys := map[wgtypes.Key]bool{}
	paths := make([]AttachmentPath, 0, len(grant.Gateways))
	for i, gw := range grant.Gateways {
		private := keys[gw.Gateway]
		if gw.Gateway == machine || gw.Gateway == empty || identities[gw.Gateway] || gw.ListenPort == 0 || ports[gw.ListenPort] ||
			!claim(gw.Local) || !claim(gw.Peer) || gw.MTU < 1280 || gw.MTU > 9000 || gw.PublicKey == (wgtypes.Key{}) || private == (wgtypes.Key{}) {
			return nil, fmt.Errorf("invalid gateway %d", i)
		}
		localKey := private.PublicKey()
		if localKey == gw.PublicKey || seenKeys[localKey] || seenKeys[gw.PublicKey] {
			return nil, fmt.Errorf("duplicate peer identity")
		}
		seenKeys[localKey], seenKeys[gw.PublicKey] = true, true
		// Time-ordered IDs can have identical leading bytes.
		digest := sha256.Sum256(gw.Gateway[:])
		name := fmt.Sprintf("ega%x", digest[:6])
		if names[name] {
			return nil, fmt.Errorf("gateway device collision")
		}
		names[name], ports[gw.ListenPort], identities[gw.Gateway] = true, true, true
		paths = append(paths, AttachmentPath{Gateway: gw.Gateway, Revision: grant.Revision, Service: host(grant.Service), Metric: 100 + i, Tunnel: WireGuardLink{
			Name: name, PrivateKey: private.String(), PeerPublicKey: gw.PublicKey.String(), ListenPort: int(gw.ListenPort),
			Endpoint: gw.Endpoint, LocalAddress: host(gw.Local), PeerTunnel: gw.Peer, MTU: gw.MTU,
			AllowedPrefixes: []netip.Prefix{host(gw.Peer), host(grant.Service)},
		}})
	}
	return paths, nil
}

// GatewayHealth is the most recent local observation for a service via one
// gateway, after probe thresholds and recovery hold-down have been applied.
type GatewayHealth struct {
	Revision uint64
	Service  netip.Addr
	Observed time.Time
	Ready    bool
}

func SelectAttachment(paths []AttachmentPath, health map[[16]byte]GatewayHealth, now time.Time, maxAge time.Duration) (AttachmentPath, bool) {
	for _, path := range paths {
		h := health[path.Gateway]
		if h.Ready && h.Revision == path.Revision && h.Service == path.Service.Addr() &&
			!h.Observed.IsZero() && !h.Observed.After(now) && now.Sub(h.Observed) < maxAge {
			return path, true
		}
	}
	return AttachmentPath{}, false
}
