package policy

import (
	"net/netip"
	"strings"
)

const CDNBindPrefix = "cdn_bind_"

// CDNBinding accepts only canonical, unscoped addresses from the CDN worker.
// A wildcard represents the entire listening socket, even for a single VIP.
func CDNBinding(feature string) (netip.AddrPort, bool) {
	raw, ok := strings.CutPrefix(feature, CDNBindPrefix)
	if !ok || len(raw) > 47 {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(raw)
	ip := ap.Addr()
	return ap, err == nil && ap.Port() != 0 && ip.Zone() == "" && !ip.Is4In6() && !ip.IsMulticast() && ap.String() == raw
}
