package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"

	"edge.local/platform/apps/proxy/internal/egress"
	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	contract "edge.local/platform/contracts/policy"
)

const (
	settingsFile        = "proxy.json"
	settingsVersion     = 1
	maxSettingsFileSize = 1 << 20
	maxSettingsEntries  = 4096
)

type settings struct {
	approved map[netip.Addr]bool
	egress   map[[16]byte]egress.Sources
}

// Local configuration supplies interface addresses only. The legacy
// policies field remains readable during upgrades but never grants access.
type settingsDocument struct {
	AllowedSources []string                `json:"allowed_sources,omitempty"`
	Version        uint32                  `json:"version"`
	Policies       map[string]policyRecord `json:"policies"`
	Egress         map[string]egressRecord `json:"egress"`
}

type policyRecord struct {
	MaxConnections uint32   `json:"max_connections"`
	MaxDevices     uint32   `json:"max_devices"`
	RateBPS        uint64   `json:"rate_bps"`
	Sources        []string `json:"sources"`
}

type egressRecord struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

func loadSettings(dir string) (*settings, error) {
	raw, err := readPrivate(dir, settingsFile)
	if errors.Is(err, os.ErrNotExist) {
		return &settings{egress: make(map[[16]byte]egress.Sources)}, nil
	}
	if err != nil || len(raw) == 0 || len(raw) > maxSettingsFileSize {
		return nil, errInvalid
	}
	var document settingsDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil || decoder.Decode(&struct{}{}) != io.EOF || document.Version != settingsVersion ||
		len(document.AllowedSources) > maxSettingsEntries || len(document.Policies) > maxSettingsEntries || len(document.Egress) > maxSettingsEntries {
		return nil, errInvalid
	}
	out := &settings{egress: make(map[[16]byte]egress.Sources, len(document.Egress))}
	out.approved = make(map[netip.Addr]bool, len(document.AllowedSources))
	for _, raw := range document.AllowedSources {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() && !ip.IsLoopback() || out.approved[ip] {
			return nil, errInvalid
		}
		out.approved[ip] = true
	}
	for rawID, record := range document.Egress {
		id, ok := settingsID(rawID)
		if !ok || id == ([16]byte{}) {
			return nil, errInvalid
		}
		source := egress.Sources{}
		if record.IPv4 != "" {
			source.IPv4, err = configuredSource(record.IPv4, true)
			if err != nil {
				return nil, errInvalid
			}
		}
		if record.IPv6 != "" {
			source.IPv6, err = configuredSource(record.IPv6, false)
			if err != nil {
				return nil, errInvalid
			}
		}
		if !source.IPv4.IsValid() && !source.IPv6.IsValid() {
			return nil, errInvalid
		}
		out.egress[id] = source
	}
	return out, nil
}

func settingsID(raw string) ([16]byte, bool) {
	var id [16]byte
	if len(raw) != 32 {
		return id, false
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != len(id) {
		return id, false
	}
	copy(id[:], decoded)
	return id, true
}

func configuredSource(raw string, ipv4 bool) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() {
		return netip.Addr{}, errInvalid
	}
	if ipv4 && !addr.Is4() || !ipv4 && (!addr.Is6() || addr.Is4In6()) {
		return netip.Addr{}, errInvalid
	}
	if !ipv4 && addr.IsLinkLocalUnicast() {
		// A link-local source requires an interface zone, which the control
		// artifact cannot carry and this worker deliberately does not infer.
		return netip.Addr{}, errInvalid
	}
	return addr, nil
}

func signedPolicies(bindings []*access.Binding) (map[[16]byte]limits.Policy, error) {
	out := make(map[[16]byte]limits.Policy)
	for _, binding := range bindings {
		if binding == nil {
			return nil, errInvalid
		}
		if len(binding.AccessPolicyId) == 0 && binding.AccessPolicy == nil {
			continue
		}
		if len(binding.AccessPolicyId) != 16 || binding.AccessPolicy == nil {
			return nil, errInvalid
		}
		raw := binding.AccessPolicy
		policy := limits.Policy{MaxConnections: raw.MaxConnections, MaxDevices: raw.MaxDevices, RateBPS: raw.RateBps}
		if len(raw.Sources) > contract.MaxProxyPolicySources {
			return nil, errInvalid
		}
		for _, source := range raw.Sources {
			prefix, err := netip.ParsePrefix(source)
			if err != nil || !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return nil, errInvalid
			}
			policy.Sources = append(policy.Sources, prefix)
		}
		var key [16]byte
		copy(key[:], binding.AccessPolicyId)
		if key == ([16]byte{}) {
			return nil, errInvalid
		}
		if prior, exists := out[key]; exists && !prior.Equal(policy) {
			return nil, errInvalid
		}
		out[key] = policy
	}
	return out, nil
}

func (s *settings) sources(ref []byte) (egress.Sources, error) {
	if len(ref) == 0 {
		return egress.Sources{}, nil
	}
	if len(ref) != 16 || s == nil {
		return egress.Sources{}, errInvalid
	}
	source, ok := s.egress[[16]byte(ref)]
	if !ok {
		return egress.Sources{}, errInvalid
	}
	return source, nil
}

// Managed plans require both an authenticated source pair and host approval.
// Check the actual bind before accepting or restoring the revision so the
// operator never sees a verified assignment for an unusable local address.
func (s *settings) planSources(plan *artifact.ProxyPlan, public bool) (egress.Sources, error) {
	if plan.Egress == nil {
		return s.sources(plan.EgressPolicyRef)
	}
	if s == nil || len(plan.EgressPolicyRef) != 16 || [16]byte(plan.EgressPolicyRef) == ([16]byte{}) {
		return egress.Sources{}, errInvalid
	}
	var pair egress.Sources
	for _, family := range []struct {
		raw  []byte
		size int
		out  *netip.Addr
	}{
		{plan.Egress.Ipv4, 4, &pair.IPv4}, {plan.Egress.Ipv6, 16, &pair.IPv6},
	} {
		if len(family.raw) == 0 {
			continue
		}
		ip, ok := netip.AddrFromSlice(family.raw)
		if !ok || len(family.raw) != family.size || ip.Is4In6() ||
			!s.approved[ip] || public == ip.IsLoopback() {
			return egress.Sources{}, errInvalid
		}
		*family.out = ip
	}
	if pair == (egress.Sources{}) {
		return pair, errInvalid
	}
	for _, ip := range []netip.Addr{pair.IPv4, pair.IPv6} {
		if !ip.IsValid() {
			continue
		}
		conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
		if err != nil {
			return egress.Sources{}, errInvalid
		}
		_ = conn.Close()
	}
	return pair, nil
}

func (s *settings) egressFor(ref []byte, target netip.Addr) (netip.Addr, error) {
	source, err := s.sources(ref)
	if err != nil {
		return netip.Addr{}, err
	}
	addr, ok := source.ForTarget(target.Unmap())
	if !ok {
		return netip.Addr{}, errInvalid
	}
	return addr, nil
}
