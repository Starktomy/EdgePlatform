// Package netpolicy defines the public destination boundary shared by CDN
// and proxy workers. Callers must also exclude the node's own addresses.
package netpolicy

import (
	_ "embed"
	"net/netip"
	"strings"
)

// Conservative exclusions from both IANA special-purpose registries and
// the Azure platform virtual IP. Rust embeds this same file. IPv6 is
// restricted to 2000::/3 first, excluding mapped and translation addresses.
//
//go:embed excluded.cidr
var networks string

var excluded = func() []netip.Prefix {
	var result []netip.Prefix
	for _, network := range strings.Fields(networks) {
		result = append(result, netip.MustParsePrefix(network))
	}
	return result
}()

// PublicIP rejects scoped and special-purpose addresses. Never unmap
// untrusted literals or wire addresses before applying this check.
func PublicIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || (ip.Is6() && ip.As16()[0]&0xe0 != 0x20) {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// DNSName checks an already normalized ASCII hostname for public egress.
func DNSName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa", ".onion", ".invalid"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}
