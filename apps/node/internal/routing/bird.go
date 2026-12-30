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
	// RRClient belongs only on the reflector. Reflect is an independent
	// exact allow-list for routes learned on other authorized iBGP peers.
	RRClient bool
	Reflect  []netip.Prefix
}

type Config struct {
	BGPEnabled bool
	RouterID   netip.Addr
	LocalASN   uint32
	FibMode    string
	ECMP       bool
	ECMPMax    uint32
	RPKI       []netip.AddrPort
	Origin     []netip.Prefix
	Peers      []Peer
}

// Render produces a complete BIRD configuration. Every BGP channel has an
// explicit allow-list and a reject-all terminal rule; a missing list never
// widens into an implicit accept.
func Render(cfg Config) ([]byte, error) {
	return render(cfg, nil)
}

func render(cfg Config, site []byte) ([]byte, error) {
	if !cfg.RouterID.Is4() || cfg.RouterID.IsUnspecified() || cfg.LocalASN == 0 || !validFibMode(cfg.FibMode) {
		return nil, fmt.Errorf("invalid BIRD router identity or FIB mode")
	}
	if cfg.ECMP && (cfg.ECMPMax < 2 || cfg.ECMPMax > 16) || !cfg.ECMP && cfg.ECMPMax != 0 {
		return nil, fmt.Errorf("invalid ECMP path limit")
	}
	if len(cfg.RPKI) > 4 {
		return nil, fmt.Errorf("too many RPKI servers")
	}
	seenRPKI := make(map[netip.AddrPort]bool, len(cfg.RPKI))
	for _, server := range cfg.RPKI {
		if !server.IsValid() || server.Port() == 0 || server.Addr().Zone() != "" ||
			server.Addr().IsUnspecified() || server.Addr().IsMulticast() || seenRPKI[server] {
			return nil, fmt.Errorf("invalid RPKI server")
		}
		seenRPKI[server] = true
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
	if len(site) > 0 {
		out.Write(site)
		out.WriteByte('\n')
	}
	writeKernel(&out, "edge_kernel4", "ipv4", cfg.FibMode, cfg.ECMP, cfg.ECMPMax, false)
	writeKernel(&out, "edge_kernel6", "ipv6", cfg.FibMode, cfg.ECMP, cfg.ECMPMax, len(site) > 0)
	if len(cfg.RPKI) > 0 {
		writeRPKI(&out, cfg.RPKI)
	}
	writeOrigin(&out, "edge_origin4", "ipv4", origin, false)
	writeOrigin(&out, "edge_origin6", "ipv6", origin, true)
	if len(site) == 0 && slices.ContainsFunc(cfg.Peers, func(p Peer) bool { return p.BFD }) {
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
			writeFullTableFilter(&out, importName, family, len(cfg.RPKI) > 0, len(site) > 0 && family == "ipv6")
		} else {
			writeImportFilter(&out, importName, family, len(cfg.RPKI) > 0, peer.Import)
		}
		condition := "source = RTS_STATIC && "
		if len(site) > 0 && family == "ipv6" {
			condition += `proto = "edge_origin6" && edge_site_export6() && `
		}
		if err := writePeerExport(&out, cfg, peer, exportName, condition); err != nil {
			return nil, fmt.Errorf("peer %d: %w", i, err)
		}
		fmt.Fprintf(&out, "protocol bgp %s {\n", name)
		fmt.Fprintf(&out, "  local %s as %d;\n", peer.LocalIP, cfg.LocalASN)
		fmt.Fprintf(&out, "  neighbor %s as %d;\n", peer.RemoteIP, peer.RemoteASN)
		if peer.RRClient {
			fmt.Fprintf(&out, "  rr client;\n  rr cluster id %s;\n", cfg.RouterID)
		}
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
			if peer.RemoteASN == cfg.LocalASN {
				// Bound the recovery delay for private links after BFD fires.
				// Keep the normal error backoff toward external providers.
				fmt.Fprintln(&out, "  connect delay time 1;")
				fmt.Fprintln(&out, "  connect retry time 5;")
				fmt.Fprintln(&out, "  error wait time 1, 5;")
			}
		}
		if len(site) > 0 && peer.RemoteASN != cfg.LocalASN && peer.ImportFullTable {
			fmt.Fprintln(&out, "  enforce first as on;")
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
		peer.RemoteIP.IsUnspecified() || peer.LocalIP.Is4In6() || peer.RemoteIP.Is4In6() ||
		peer.LocalIP.Zone() != "" || peer.RemoteIP.Zone() != "" ||
		peer.LocalIP.IsMulticast() || peer.RemoteIP.IsMulticast() ||
		peer.LocalIP == peer.RemoteIP || peer.LocalIP.Is6() != peer.RemoteIP.Is6() ||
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

func writeKernel(out *bytes.Buffer, name, family, mode string, ecmp bool, limit uint32, site bool) {
	if mode == "none" {
		return
	}
	fmt.Fprintf(out, "protocol kernel %s {\n  %s {\n", name, family)
	switch {
	case site && (mode == "full" || mode == "filtered"):
		full := "false"
		if mode == "full" {
			full = "true"
		}
		fmt.Fprintf(out, "    export where edge_site_kernel6(%s);\n", full)
	case mode == "full":
		fmt.Fprintln(out, "    export all;")
	case mode == "filtered":
		// Keep imported BGP routes in the RIB. Only locally originated
		// prefixes go to Linux, preserving the existing host default route.
		fmt.Fprintln(out, "    export filter { if source = RTS_STATIC then accept; reject; };")
	case mode == "default":
		fmt.Fprintln(out, "    export filter { if source = RTS_STATIC || net.len = 0 then accept; reject; };")
	}
	fmt.Fprintln(out, "    import none;")
	fmt.Fprintln(out, "  };")
	if ecmp {
		fmt.Fprintf(out, "  merge paths on limit %d;\n", limit)
	}
	fmt.Fprintln(out, "  scan time 10;")
	fmt.Fprintln(out, "}")
}

func writeRPKI(out *bytes.Buffer, servers []netip.AddrPort) {
	fmt.Fprintln(out, "roa4 table edge_roa4;")
	fmt.Fprintln(out, "roa6 table edge_roa6;")
	for index, server := range servers {
		fmt.Fprintf(out, "protocol rpki edge_rpki%d {\n", index)
		fmt.Fprintln(out, "  roa4 { table edge_roa4; };")
		fmt.Fprintln(out, "  roa6 { table edge_roa6; };")
		fmt.Fprintf(out, "  remote %q port %d;\n", server.Addr().String(), server.Port())
		fmt.Fprintln(out, "  retry keep 90;")
		fmt.Fprintln(out, "  refresh keep 900;")
		fmt.Fprintln(out, "  expire keep 172800;")
		fmt.Fprintln(out, "}")
	}
}

func writeFullTableFilter(out *bytes.Buffer, name, family string, rpki, site bool) {
	fmt.Fprintf(out, "filter %s {\n", name)
	if site {
		fmt.Fprintln(out, "  if !edge_site_import6() then reject;")
	}
	writeRPKIGuard(out, family, rpki)
	fmt.Fprintln(out, "  if net.len > 0 then accept; reject;")
	fmt.Fprintln(out, "}")
}

func dedupPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) <= 1 {
		return prefixes
	}
	sorted := slices.Clone(prefixes)
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := sorted[:0]
	for _, p := range sorted {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out
}

func writeImportFilter(out *bytes.Buffer, name, family string, rpki bool, prefixes []netip.Prefix) {
	prefixes = dedupPrefixes(prefixes)
	if len(prefixes) == 0 {
		fmt.Fprintf(out, "filter %s { reject; }\n", name)
		return
	}
	fmt.Fprintf(out, "filter %s {\n", name)
	writeRPKIGuard(out, family, rpki)
	fmt.Fprint(out, "  if net ~ [")
	for i, prefix := range prefixes {
		if i > 0 {
			fmt.Fprint(out, ", ")
		}
		fmt.Fprint(out, prefix)
	}
	fmt.Fprintln(out, "] then accept; reject;")
	fmt.Fprintln(out, "}")
}

func writeRPKIGuard(out *bytes.Buffer, family string, enabled bool) {
	if !enabled {
		return
	}
	table := "edge_roa4"
	if family == "ipv6" {
		table = "edge_roa6"
	}
	fmt.Fprintf(out, "  if roa_check(%s, net, bgp_path.last) = ROA_INVALID then reject;\n", table)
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
	prefixes = dedupPrefixes(prefixes)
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

// Reflection does not reuse the local origination filter. Only exact
// prefixes imported from explicitly configured iBGP neighbors qualify.
func writePeerExport(out *bytes.Buffer, cfg Config, dst Peer, name, localCondition string) error {
	if (dst.RRClient || len(dst.Reflect) > 0) && (dst.RemoteASN != cfg.LocalASN || dst.ImportFullTable || !cfg.BGPEnabled) {
		return fmt.Errorf("reflection requires enabled iBGP with explicit imports")
	}
	if len(dst.Reflect) == 0 {
		writeFilter(out, name, localCondition, dst.Export)
		return nil
	}
	if len(dst.Reflect) > 4096 || validatePrefixes(dst.Reflect, dst.RemoteIP.Is6(), false) != nil {
		return fmt.Errorf("invalid reflection allow-list")
	}
	sources := []string{}
	permitted := map[netip.Prefix]bool{}
	for _, src := range cfg.Peers {
		if src.RemoteIP == dst.RemoteIP || src.RemoteASN != cfg.LocalASN || src.RemoteIP.Is4() != dst.RemoteIP.Is4() ||
			src.ImportFullTable || len(src.Import) == 0 || !src.RRClient && !dst.RRClient {
			continue
		}
		for _, p := range src.Import {
			permitted[p] = true
		}
		sources = append(sources, fmt.Sprintf(`proto = "%s"`, birdPeerName(src.RemoteIP)))
	}
	reflect := dedupPrefixes(dst.Reflect)
	reflected := make([]string, len(reflect))
	for i, p := range reflect {
		if !permitted[p] || slices.Contains(cfg.Origin, p) {
			return fmt.Errorf("missing iBGP source or conflicting local origin")
		}
		reflected[i] = p.String()
	}
	fmt.Fprintf(out, "filter %s {\n", name)
	export := dedupPrefixes(dst.Export)
	if len(export) > 0 {
		prefixes := make([]string, len(export))
		for i, p := range export {
			prefixes[i] = p.String()
		}
		fmt.Fprintf(out, "  if %snet ~ [%s] then accept;\n", localCondition, strings.Join(prefixes, ", "))
	}
	fmt.Fprintf(out, "  if source = RTS_BGP && (%s) && net ~ [%s] then accept;\n  reject;\n}\n", strings.Join(sources, " || "), strings.Join(reflected, ", "))
	return nil
}
