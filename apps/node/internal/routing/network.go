package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/netpolicy"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func accessKey(dir string) (wgtypes.Key, error) {
	var key wgtypes.Key
	path := filepath.Join(dir, "wg-access.key")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		key, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return key, err
		}
		return key, writePrivate(path, key[:])
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != 32 {
		return key, errors.New("invalid local WireGuard key file")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) != 32 || bytes.Equal(raw, key[:]) {
		return key, errors.New("invalid local WireGuard key")
	}
	copy(key[:], raw)
	return key, nil
}

func (w *Worker) accessFeature() string {
	key := w.accessKey.PublicKey()
	return netpolicy.PublicKeyFeature + base64.RawURLEncoding.EncodeToString(key[:])
}

func hostManaged(plan *artifact.RouterPlan) bool {
	return plan.GetIntent().GetEngine() == control.RoutingIntent_HOST_NETWORK_V1
}

func kernelOnly(plan *artifact.RouterPlan) bool {
	return hostManaged(plan) && !plan.Intent.BgpEnabled
}

func validateNetwork(plan *artifact.RouterPlan, links []WireGuardLink) error {
	if !hostManaged(plan) {
		if len(plan.HostAddresses)+len(plan.ServiceTunnels) != 0 {
			return errors.New("host capability missing")
		}
		return nil
	}
	if len(plan.HostAddresses) > 64 || len(plan.ServiceTunnels)+len(links) > 16 ||
		!plan.Intent.Enabled && len(plan.HostAddresses)+len(plan.ServiceTunnels) > 0 ||
		kernelOnly(plan) && (plan.FibMode != "none" || len(plan.OriginPrefixes) != 0) {
		return errors.New("unsupported host routing policy")
	}
	used := map[string]bool{}
	ports := map[int]bool{}
	names := map[string]bool{}
	for _, l := range links {
		ports[l.ListenPort] = true
		used[l.LocalAddress.Addr().String()], used[l.PeerTunnel.String()] = true, true
		used[l.Endpoint.Addr().String()] = true
		names[l.Name] = true
	}
	for _, a := range plan.HostAddresses {
		if !netpolicy.ValidateHostAddress(a) || used[a.Address] || a.ExpiresUnix <= 0 {
			return errors.New("invalid business address")
		}
		used[a.Address] = true
		for _, raw := range plan.OriginPrefixes {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return err
			}
			if !prefix.Contains(netip.MustParseAddr(a.Address)) {
				continue
			}
			if raw != a.Prefix || a.ProbePort == 0 || !slices.ContainsFunc(plan.Peers, func(p *artifact.Peer) bool { return slices.Contains(p.GetExportPrefixes(), raw) }) {
				return errors.New("advertised address needs exact coverage and probe")
			}
		}
	}
	peerKeys := map[string]bool{}
	for _, t := range plan.ServiceTunnels {
		if t == nil || len(t.PeerMachineId) != 16 || len(t.LinkId) != 16 || len(t.LocalPublicKey) != 32 || len(t.PeerPublicKey) != 32 ||
			bytes.Equal(t.LocalPublicKey, t.PeerPublicKey) || bytes.Equal(t.PeerPublicKey, make([]byte, 32)) || peerKeys[string(t.PeerPublicKey)] ||
			t.ListenPort < 1024 || t.ListenPort > 65535 || ports[int(t.ListenPort)] || t.Mtu < 1280 || t.Mtu > 9000 ||
			len(t.ServiceIps) != 1 || t.ServiceIps[0] != t.PeerIp {
			return errors.New("invalid service tunnel")
		}
		src, e1 := netip.ParseAddr(t.LocalIp)
		dst, e2 := netip.ParseAddr(t.PeerIp)
		ep, e3 := netip.ParseAddrPort(t.Endpoint)
		if e1 != nil || e2 != nil || e3 != nil || src.String() != t.LocalIp || dst.String() != t.PeerIp || src == dst ||
			!netpolicy.ServiceIP(src) || !netpolicy.ServiceIP(dst) || src.BitLen() != dst.BitLen() ||
			ep.Port() < 1024 || !netpolicy.PublicIP(ep.Addr()) && !netpolicy.ServiceIP(ep.Addr()) ||
			used[t.LocalIp] || used[t.PeerIp] || names[serviceName(t)] {
			return errors.New("unsafe service tunnel path")
		}
		used[t.LocalIp], used[t.PeerIp] = true, true
		ports[int(t.ListenPort)], peerKeys[string(t.PeerPublicKey)], names[serviceName(t)] = true, true, true
	}
	for _, t := range plan.ServiceTunnels {
		if used[netip.MustParseAddrPort(t.Endpoint).Addr().String()] {
			return errors.New("recursive service tunnel")
		}
	}
	return nil
}

func serviceName(t *artifact.ServiceTunnel) string {
	digest := sha256.Sum256(t.PeerMachineId)
	return fmt.Sprintf("egs%x", digest[:6])
}

// Keys are pinned by the review. Swapping a worker requires a new review.
func (w *Worker) compile(plan *artifact.RouterPlan, machine []byte) (Config, []WireGuardLink, error) {
	if w.speaker.HostOnly && !kernelOnly(plan) {
		return Config{}, nil, errors.New("host-only worker denies BGP")
	}
	cfg, links, err := Compile(plan)
	if err != nil {
		return cfg, nil, err
	}
	local := w.accessKey.PublicKey()
	for _, t := range plan.ServiceTunnels {
		if bytes.Equal(t.PeerMachineId, machine) || !bytes.Equal(t.LocalPublicKey, local[:]) {
			return Config{}, nil, errors.New("service key or peer changed")
		}
		src, dst := netip.MustParseAddr(t.LocalIp), netip.MustParseAddr(t.PeerIp)
		links = append(links, WireGuardLink{Name: serviceName(t), PrivateKey: w.accessKey.String(), PeerPublicKey: base64.StdEncoding.EncodeToString(t.PeerPublicKey),
			ListenPort: int(t.ListenPort), Endpoint: netip.MustParseAddrPort(t.Endpoint), MTU: int(t.Mtu),
			PeerTunnel: dst, LocalAddress: netip.PrefixFrom(src, src.BitLen()), AllowedPrefixes: []netip.Prefix{netip.PrefixFrom(dst, dst.BitLen())}})
	}
	return cfg, links, nil
}

// A worker reports readiness for managed addresses only after seeing
// the exact intended prefix on an established export, not a route count.
func (s BIRDSpeaker) checkExports(ctx context.Context, p *artifact.RouterPlan, samples []*control.RoutingPeerSample) error {
	needed := map[string]bool{}
	for _, a := range p.GetHostAddresses() {
		if slices.Contains(p.OriginPrefixes, a.Prefix) {
			needed[a.Prefix] = true
		}
	}
	for _, peer := range p.GetPeers() {
		if len(needed) == 0 {
			break
		}
		if !slices.ContainsFunc(peer.ExportPrefixes, func(prefix string) bool { return needed[prefix] }) ||
			!slices.ContainsFunc(samples, func(sample *control.RoutingPeerSample) bool {
				return bytes.Equal(sample.PeerId, peer.Id) && sample.State == "established"
			}) {
			continue
		}
		addr, ok := netip.AddrFromSlice(peer.RemoteIp)
		if !ok {
			return errors.New("invalid origin peer")
		}
		// Query only the requested prefix, never an unrestricted route dump.
		for prefix := range needed {
			if !slices.Contains(peer.ExportPrefixes, prefix) {
				continue
			}
			raw, err := s.command(ctx, s.Client, "-s", s.Socket, "show route "+prefix+" export "+birdPeerName(addr))
			if err != nil || len(raw) > 1<<20 {
				continue
			}
			for line := range strings.SplitSeq(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == prefix {
					delete(needed, prefix)
					break
				}
			}
		}
	}
	if len(needed) > 0 {
		return errors.New("missing BGP service export")
	}
	return nil
}

func expiredHosts(p *artifact.RouterPlan) bool {
	return slices.ContainsFunc(p.GetHostAddresses(), func(a *artifact.HostAddress) bool { return a.ExpiresUnix <= time.Now().Unix() })
}
