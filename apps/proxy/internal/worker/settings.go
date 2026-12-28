package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"

	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
)

const (
	settingsFile        = "proxy.json"
	settingsVersion     = 1
	maxSettingsFileSize = 1 << 20
	maxSettingsEntries  = 4096
)

type egressSource struct {
	ipv4 netip.Addr
	ipv6 netip.Addr
}

func (s egressSource) forTarget(target netip.Addr) (netip.Addr, bool) {
	target = target.Unmap()
	if target.Is4() && s.ipv4.IsValid() {
		return s.ipv4, true
	}
	if target.Is6() && s.ipv6.IsValid() {
		return s.ipv6, true
	}
	return netip.Addr{}, false
}

type settings struct {
	policies map[[16]byte]limits.Policy
	egress   map[[16]byte]egressSource
}

// settingsDocument is the operator-owned proxy.json mirror. Policy ids match
// Binding.AccessPolicyId and egress ids match ProxyPlan.EgressPolicyRef; an
// advertised id without a local entry is rejected rather than silently
// dropping a commercial or source-address restriction.
type settingsDocument struct {
	Version  uint32                  `json:"version"`
	Policies map[string]policyRecord `json:"policies"`
	Egress   map[string]egressRecord `json:"egress"`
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
		return &settings{policies: make(map[[16]byte]limits.Policy), egress: make(map[[16]byte]egressSource)}, nil
	}
	if err != nil || len(raw) == 0 || len(raw) > maxSettingsFileSize {
		return nil, errInvalid
	}
	var document settingsDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil || decoder.Decode(&struct{}{}) != io.EOF || document.Version != settingsVersion ||
		len(document.Policies) > maxSettingsEntries || len(document.Egress) > maxSettingsEntries {
		return nil, errInvalid
	}
	out := &settings{policies: make(map[[16]byte]limits.Policy, len(document.Policies)), egress: make(map[[16]byte]egressSource, len(document.Egress))}
	for rawID, record := range document.Policies {
		id, ok := settingsID(rawID)
		if !ok || id == ([16]byte{}) {
			return nil, errInvalid
		}
		policy := limits.Policy{MaxConnections: record.MaxConnections, MaxDevices: record.MaxDevices, RateBPS: record.RateBPS}
		for _, rawPrefix := range record.Sources {
			prefix, err := netip.ParsePrefix(rawPrefix)
			if err != nil || !prefix.IsValid() {
				return nil, errInvalid
			}
			policy.Sources = append(policy.Sources, prefix.Masked())
		}
		out.policies[id] = policy
	}
	for rawID, record := range document.Egress {
		id, ok := settingsID(rawID)
		if !ok || id == ([16]byte{}) {
			return nil, errInvalid
		}
		source := egressSource{}
		if record.IPv4 != "" {
			source.ipv4, err = configuredSource(record.IPv4, true)
			if err != nil {
				return nil, errInvalid
			}
		}
		if record.IPv6 != "" {
			source.ipv6, err = configuredSource(record.IPv6, false)
			if err != nil {
				return nil, errInvalid
			}
		}
		if !source.ipv4.IsValid() && !source.ipv6.IsValid() {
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

func (s *settings) policyFor(id [16]byte) (limits.Policy, error) {
	if id == ([16]byte{}) {
		return limits.Policy{}, nil
	}
	if s == nil {
		return limits.Policy{}, errInvalid
	}
	policy, ok := s.policies[id]
	if !ok {
		return limits.Policy{}, errInvalid
	}
	return policy, nil
}

func signedPolicies(bindings []*access.Binding) (map[[16]byte]limits.Policy, error) {
	out := make(map[[16]byte]limits.Policy)
	for _, binding := range bindings {
		if binding == nil || binding.AccessPolicy == nil {
			continue
		}
		if len(binding.AccessPolicyId) != 16 {
			return nil, errInvalid
		}
		raw := binding.AccessPolicy
		policy := limits.Policy{MaxConnections: raw.MaxConnections, MaxDevices: raw.MaxDevices, RateBPS: raw.RateBps}
		if len(raw.Sources) > 256 {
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
		if prior, exists := out[key]; exists && !samePolicy(prior, policy) {
			return nil, errInvalid
		}
		out[key] = policy
	}
	return out, nil
}

func samePolicy(a, b limits.Policy) bool {
	if a.MaxConnections != b.MaxConnections || a.MaxDevices != b.MaxDevices || a.RateBPS != b.RateBPS ||
		len(a.Sources) != len(b.Sources) {
		return false
	}
	for index := range a.Sources {
		if a.Sources[index] != b.Sources[index] {
			return false
		}
	}
	return true
}

func (s *settings) egressFor(ref []byte, target netip.Addr) (netip.Addr, error) {
	if len(ref) == 0 {
		return netip.Addr{}, nil
	}
	if len(ref) != 16 || s == nil {
		return netip.Addr{}, errInvalid
	}
	var id [16]byte
	copy(id[:], ref)
	source, ok := s.egress[id]
	if !ok {
		return netip.Addr{}, errInvalid
	}
	addr, ok := source.forTarget(target)
	if !ok {
		return netip.Addr{}, errInvalid
	}
	return addr, nil
}
