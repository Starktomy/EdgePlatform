package routing

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"google.golang.org/protobuf/proto"
	"net/netip"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type WireGuardLink struct {
	Name            string
	PrivateKey      string
	PeerPublicKey   string
	ListenPort      int
	PeerTunnel      netip.Addr
	LocalAddress    netip.Prefix
	Endpoint        netip.AddrPort
	MTU             int
	AllowedPrefixes []netip.Prefix
}

func Compile(plan *artifact.RouterPlan) (Config, []WireGuardLink, error) {
	if plan == nil || plan.Intent == nil || plan.Intent.Engine != control.RoutingIntent_BIRD && !hostManaged(plan) || plan.LocalAsn == 0 ||
		(!plan.Intent.Enabled && (plan.Intent.BgpEnabled || len(plan.OriginPrefixes) != 0)) ||
		(!plan.Intent.BgpEnabled && (len(plan.Peers) != 0 || len(plan.Links) != 0 || plan.Ecmp || plan.EcmpMaxPaths != 0 || len(plan.RpkiServers) != 0)) ||
		len(plan.Links) != len(plan.Intent.EnabledWireguardLinks) ||
		len(plan.RouterIdV4) != 4 || (plan.FibMode != "full" && plan.FibMode != "filtered" && plan.FibMode != "default" && plan.FibMode != "none") {
		return Config{}, nil, fmt.Errorf("invalid routing plan envelope")
	}
	if plan.Ecmp && (plan.EcmpMaxPaths < 2 || plan.EcmpMaxPaths > 16) || !plan.Ecmp && plan.EcmpMaxPaths != 0 {
		return Config{}, nil, fmt.Errorf("invalid ECMP path limit")
	}
	routerID, ok := netip.AddrFromSlice(plan.RouterIdV4)
	if !ok || !routerID.Is4() || routerID.IsUnspecified() {
		return Config{}, nil, fmt.Errorf("invalid router identifier")
	}
	cfg := Config{BGPEnabled: plan.Intent.BgpEnabled, RouterID: routerID, LocalASN: plan.LocalAsn, FibMode: plan.FibMode,
		ECMP: plan.Ecmp, ECMPMax: plan.EcmpMaxPaths}
	if !plan.Intent.Enabled {
		cfg.FibMode = "none"
	}
	if len(plan.RpkiServers) > 4 {
		return Config{}, nil, fmt.Errorf("too many RPKI servers")
	}
	for _, raw := range plan.RpkiServers {
		server, err := netip.ParseAddrPort(raw)
		if err != nil || server.String() != raw || server.Port() == 0 || server.Addr().Zone() != "" ||
			server.Addr().IsUnspecified() || server.Addr().IsMulticast() {
			return Config{}, nil, fmt.Errorf("invalid RPKI server")
		}
		cfg.RPKI = append(cfg.RPKI, server)
	}
	for _, raw := range plan.OriginPrefixes {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || prefix.Bits() == 0 {
			return Config{}, nil, fmt.Errorf("invalid origin prefix")
		}
		cfg.Origin = append(cfg.Origin, prefix)
	}
	for _, peer := range plan.Peers {
		if peer == nil || peer.PeerAsn == 0 || peer.MaxPrefixes == 0 || peer.Multihop == 0 ||
			len(peer.LocalIp) == 0 || len(peer.RemoteIp) == 0 {
			return Config{}, nil, fmt.Errorf("invalid BGP peer")
		}
		local, okLocal := netip.AddrFromSlice(peer.LocalIp)
		remote, okRemote := netip.AddrFromSlice(peer.RemoteIp)
		if !okLocal || !okRemote {
			return Config{}, nil, fmt.Errorf("invalid BGP peer address")
		}
		item := Peer{
			Name: fmt.Sprintf("peer-%x", peer.Id), LocalIP: local, RemoteIP: remote,
			RemoteASN: peer.PeerAsn, MaxPrefixes: uint64(peer.MaxPrefixes), Multihop: uint32(peer.Multihop),
			MD5: peer.Password, BFD: peer.Bfd, ImportFullTable: peer.ImportFullTable,
		}
		for _, raw := range peer.ImportPrefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return Config{}, nil, fmt.Errorf("invalid import prefix")
			}
			item.Import = append(item.Import, prefix)
		}
		for _, raw := range peer.ExportPrefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return Config{}, nil, fmt.Errorf("invalid export prefix")
			}
			item.Export = append(item.Export, prefix)
		}
		cfg.Peers = append(cfg.Peers, item)
	}
	links, err := CompileWireGuard(plan)
	if err != nil {
		return Config{}, nil, err
	}
	return cfg, links, validateNetwork(plan, links)
}

func CompileWireGuard(plan *artifact.RouterPlan) ([]WireGuardLink, error) {
	if plan == nil || plan.Intent == nil || !plan.Intent.Enabled || !plan.Intent.BgpEnabled {
		return nil, nil
	}
	links := make([]WireGuardLink, 0, len(plan.Links))
	names := make(map[string]bool)
	ports := make(map[uint32]bool)
	peerKeys := make(map[[32]byte]bool)
	for i, link := range plan.Links {
		if link == nil || link.Intent == nil || len(link.Intent.LinkId) != 16 || link.Intent.KeyGeneration == 0 ||
			len(link.Intent.PeerRoutingAssignmentId) != 16 || i >= len(plan.Intent.EnabledWireguardLinks) ||
			!proto.Equal(link.Intent, plan.Intent.EnabledWireguardLinks[i]) || link.ListenPort == 0 || link.ListenPort > 65535 ||
			ports[link.ListenPort] || link.Mtu > 9000 || len(link.PrivateKey) != 32 || len(link.PeerPublicKey) != 32 ||
			len(link.EndpointIp) == 0 || link.EndpointPort == 0 || link.Mtu < 1280 ||
			len(link.AllowedPrefixes) == 0 || link.LocalAddress == "" {
			return nil, fmt.Errorf("invalid WireGuard link")
		}
		var privKey, pubKey wgtypes.Key
		copy(privKey[:], link.PrivateKey)
		copy(pubKey[:], link.PeerPublicKey)
		if privKey == (wgtypes.Key{}) || pubKey == (wgtypes.Key{}) || privKey.PublicKey() == pubKey || peerKeys[pubKey] {
			return nil, fmt.Errorf("invalid WireGuard key")
		}
		peerKeys[pubKey] = true
		digest := sha256.Sum256(link.Intent.LinkId)
		name := "edgewg" + fmt.Sprintf("%x", digest[:4])
		if names[name] {
			return nil, fmt.Errorf("duplicate WireGuard interface")
		}
		names[name] = true
		ports[link.ListenPort] = true
		local, err := netip.ParsePrefix(link.LocalAddress)
		tunnel, ok := netip.AddrFromSlice(link.PeerTunnelIp)
		if err != nil || !ok || tunnel.Is4In6() || tunnel.IsUnspecified() || tunnel.IsMulticast() || tunnel == local.Addr() ||
			local.Addr().IsUnspecified() || local.Addr().IsMulticast() || local.Addr().Is4In6() ||
			tunnel.BitLen() != local.Addr().BitLen() || local.Bits() != tunnel.BitLen() {
			return nil, fmt.Errorf("invalid WireGuard local address")
		}
		endpointIP, ok := netip.AddrFromSlice(link.EndpointIp)
		if !ok || endpointIP.Is4In6() || endpointIP.IsUnspecified() || endpointIP.IsMulticast() || endpointIP == tunnel || link.EndpointPort > 65535 {
			return nil, fmt.Errorf("invalid WireGuard endpoint")
		}
		allowed := make([]netip.Prefix, 0, len(link.AllowedPrefixes))
		covered := false
		for _, raw := range link.AllowedPrefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().Is4In6() ||
				prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() {
				return nil, fmt.Errorf("invalid WireGuard allowed prefix")
			}
			allowed = append(allowed, prefix)
			covered = covered || prefix.Contains(tunnel)
		}
		if !covered {
			allowed = append(allowed, netip.PrefixFrom(tunnel, tunnel.BitLen()))
		}
		links = append(links, WireGuardLink{
			Name: name, ListenPort: int(link.ListenPort), PeerTunnel: tunnel, PrivateKey: base64.StdEncoding.EncodeToString(link.PrivateKey),
			PeerPublicKey: base64.StdEncoding.EncodeToString(link.PeerPublicKey),
			LocalAddress:  local, Endpoint: netip.AddrPortFrom(endpointIP, uint16(link.EndpointPort)),
			MTU: int(link.Mtu), AllowedPrefixes: allowed,
		})
	}
	return links, nil
}
