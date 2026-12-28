package routing

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type Peer struct {
	Name            string
	LocalIP         netip.Addr
	RemoteIP        netip.Addr
	RemoteASN       uint32
	MaxPrefixes     uint64
	ImportFullTable bool
	Multihop        uint32
	MD5             string
	Import          []netip.Prefix
	Export          []netip.Prefix
	BFD             bool
}

type Config struct {
	RouterID netip.Addr
	LocalASN uint32
	FibMode  string
	Origin   []netip.Prefix
	Peers    []Peer
}

// Render produces a complete BIRD configuration. Every BGP channel has an
// explicit allow-list and a reject-all terminal rule; a missing list never
// widens into an implicit accept.
func Render(cfg Config) ([]byte, error) {
	if !cfg.RouterID.Is4() || cfg.RouterID.IsUnspecified() || cfg.LocalASN == 0 || !validFibMode(cfg.FibMode) {
		return nil, fmt.Errorf("invalid BIRD router identity or FIB mode")
	}
	origin := slices.Clone(cfg.Origin)
	slices.SortFunc(origin, netip.Prefix.Compare)
	origin = slices.Compact(origin)
	for _, prefix := range origin {
		if validatePrefixes([]netip.Prefix{prefix}, prefix.Addr().Is6(), false) != nil {
			return nil, fmt.Errorf("invalid origin prefix")
		}
	}
	var out bytes.Buffer
	fmt.Fprintln(&out, "log stderr { error, fatal };")
	fmt.Fprintf(&out, "router id %s;\n", cfg.RouterID)
	fmt.Fprintln(&out, "protocol device {}")
	writeKernel(&out, "edge_kernel4", "ipv4", cfg.FibMode)
	writeKernel(&out, "edge_kernel6", "ipv6", cfg.FibMode)
	writeOrigin(&out, "edge_origin4", "ipv4", origin, false)
	writeOrigin(&out, "edge_origin6", "ipv6", origin, true)
	if slices.ContainsFunc(cfg.Peers, func(p Peer) bool { return p.BFD }) {
		fmt.Fprintln(&out, `protocol bfd edge_bfd {
  interface "*" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; };
  multihop { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; };
}`)
	}
	seen := make(map[string]bool)
	for i, peer := range cfg.Peers {
		if err := validatePeer(peer, cfg.FibMode == "default"); err != nil {
			return nil, fmt.Errorf("peer %d: %w", i, err)
		}
		if seen[peer.RemoteIP.String()] {
			return nil, fmt.Errorf("duplicate BGP peer %s", peer.RemoteIP)
		}
		seen[peer.RemoteIP.String()] = true
		name := birdPeerName(peer.RemoteIP)
		family := "ipv4"
		if peer.RemoteIP.Is6() {
			family = "ipv6"
		}
		importName, exportName := "edge_import_"+name, "edge_export_"+name
		if peer.ImportFullTable {
			// Full-table import is explicit and never authorizes a default route.
			fmt.Fprintf(&out, "filter %s { if net.len > 0 then accept; reject; }\n", importName)
		} else {
			writeFilter(&out, importName, "", peer.Import)
		}
		writeFilter(&out, exportName, "source = RTS_STATIC && ", peer.Export)
		fmt.Fprintf(&out, "protocol bgp %s {\n", name)
		fmt.Fprintf(&out, "  local %s as %d;\n", peer.LocalIP, cfg.LocalASN)
		fmt.Fprintf(&out, "  neighbor %s as %d;\n", peer.RemoteIP, peer.RemoteASN)
		if peer.Multihop > 1 {
			fmt.Fprintf(&out, "  multihop %d;\n", peer.Multihop)
		} else {
			// A single-hop iBGP session over a point-to-point tunnel has
			// no separate IGP table for recursive next-hop resolution.
			fmt.Fprintln(&out, "  direct;")
		}
		if peer.MD5 != "" {
			// BIRD quoted strings have no escape syntax. The validator rejects
			// quote, control and newline characters before reaching this point.
			fmt.Fprintf(&out, "  password %q;\n", peer.MD5)
		}
		if peer.BFD {
			fmt.Fprintln(&out, "  bfd on;")
		}
		fmt.Fprintln(&out, "  hold time 90;")
		fmt.Fprintf(&out, "  %s {\n", family)
		fmt.Fprintf(&out, "    import filter %s;\n", importName)
		fmt.Fprintf(&out, "    export filter %s;\n", exportName)
		fmt.Fprintf(&out, "    import limit %d action block;\n", peer.MaxPrefixes)
		fmt.Fprintln(&out, "    export limit 65535 action block;")
		fmt.Fprintln(&out, "  };")
		fmt.Fprintln(&out, "}")
	}
	return out.Bytes(), nil
}

func birdPeerName(ip netip.Addr) string { return fmt.Sprintf("edge_peer_%x", ip.AsSlice()) }

func validFibMode(mode string) bool {
	switch mode {
	case "full", "filtered", "default", "none":
		return true
	default:
		return false
	}
}

func validatePeer(peer Peer, allowDefault bool) error {
	if !peer.LocalIP.IsValid() || !peer.RemoteIP.IsValid() || peer.LocalIP.IsUnspecified() ||
		peer.RemoteIP.IsUnspecified() || peer.LocalIP.Is6() != peer.RemoteIP.Is6() ||
		peer.RemoteASN == 0 || peer.MaxPrefixes == 0 || peer.MaxPrefixes > 10_000_000 ||
		peer.Multihop < 1 || peer.Multihop > 255 {
		return fmt.Errorf("invalid endpoints, ASN, multihop, or prefix limit")
	}
	if peer.ImportFullTable && len(peer.Import) != 0 {
		return fmt.Errorf("conflicting import policies")
	}
	if len(peer.MD5) > 80 || strings.ContainsAny(peer.MD5, "\\\"\x00\r\n") || !isPrintableASCII(peer.MD5) {
		return fmt.Errorf("invalid BGP MD5 password")
	}
	if err := validatePrefixes(peer.Import, peer.RemoteIP.Is6(), allowDefault); err != nil {
		return fmt.Errorf("invalid import filter: %w", err)
	}
	if err := validatePrefixes(peer.Export, peer.RemoteIP.Is6(), false); err != nil {
		return fmt.Errorf("invalid export filter: %w", err)
	}
	return nil
}

func validatePrefixes(prefixes []netip.Prefix, v6, allowDefault bool) error {
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Is6() != v6 || prefix.Addr().Is4In6() ||
			prefix != prefix.Masked() || prefix.Addr().IsMulticast() ||
			prefix.Bits() == 0 && !allowDefault || prefix.Bits() != 0 && prefix.Addr().IsUnspecified() {
			return fmt.Errorf("prefix %s does not match neighbor family", prefix)
		}
	}
	return nil
}

func isPrintableASCII(value string) bool {
	for _, c := range []byte(value) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func writeKernel(out *bytes.Buffer, name, family, mode string) {
	if mode == "none" {
		return
	}
	fmt.Fprintf(out, "protocol kernel %s {\n  %s {\n", name, family)
	switch mode {
	case "full":
		fmt.Fprintln(out, "    export all;")
	case "filtered":
		// Keep imported BGP routes in the RIB. Only locally originated
		// prefixes go to Linux, preserving the existing host default route.
		fmt.Fprintln(out, "    export filter { if source = RTS_STATIC then accept; reject; };")
	case "default":
		fmt.Fprintln(out, "    export filter { if source = RTS_STATIC || net.len = 0 then accept; reject; };")
	}
	fmt.Fprintln(out, "    import none;")
	fmt.Fprintln(out, "  };")
	fmt.Fprintln(out, "  scan time 10;")
	fmt.Fprintln(out, "}")
}

func writeOrigin(out *bytes.Buffer, name, family string, prefixes []netip.Prefix, v6 bool) {
	fmt.Fprintf(out, "protocol static %s {\n  %s;\n", name, family)
	for _, prefix := range prefixes {
		if prefix.Addr().Is6() == v6 {
			fmt.Fprintf(out, "  route %s reject;\n", prefix)
		}
	}
	fmt.Fprintln(out, "}")
}

func writeFilter(out *bytes.Buffer, name, condition string, prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		fmt.Fprintf(out, "filter %s { reject; }\n", name)
		return
	}
	fmt.Fprintf(out, "filter %s {\n  if %snet ~ [", name, condition)
	for i, prefix := range prefixes {
		if i > 0 {
			fmt.Fprint(out, ", ")
		}
		fmt.Fprint(out, prefix)
	}
	fmt.Fprintln(out, "] then accept; reject; }")
}
