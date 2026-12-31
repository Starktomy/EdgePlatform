package policy

import (
	"net/netip"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
)

// ValidCDNOrigins also covers persisted releases being redelivered to an
// older worker. Empty plans are valid and withdraw all sites.
func ValidCDNOrigins(plan *artifact.CDNPlan) bool {
	if plan == nil || len(plan.Listeners) < 1 || len(plan.Listeners) > 8 {
		return false
	}
	if l := plan.GetCacheLimits(); l != nil && (l.MemoryMib > 4096 || l.DiskMib > 16384) {
		return false
	}
	seen := make(map[netip.Addr]bool, len(plan.Listeners))
	for _, listener := range plan.Listeners {
		listen, ok := netip.AddrFromSlice(listener.GetAddress())
		if !ok || seen[listen.Unmap()] {
			return false
		}
		seen[listen.Unmap()] = true
		if len(plan.Listeners) > 1 && (listener.Port == 0 || listener.Port > 65535 || listener.Port != plan.Listeners[0].Port ||
			listener.Transport != artifact.Listener_TCP || listener.Ipv6Only || listen.Is4In6() || listen.IsUnspecified() || listen.IsMulticast()) {
			return false
		}
		for _, site := range plan.Sites {
			if !ValidSiteOrigins(site, listen) {
				return false
			}
		}
	}
	return true
}

// ValidSiteOrigins checks both representations before any legacy backend is
// removed for wire compatibility. Every failover target is subject to the
// same restrictions as the primary.
func ValidSiteOrigins(site *artifact.Site, listen netip.Addr) bool {
	allowed := func(o *artifact.CDNOrigin) bool {
		addr, ok := netip.AddrFromSlice(o.GetAddress())
		return ok && netpolicy.PublicIP(addr) && addr != listen.Unmap() &&
			o.Port > 0 && o.Port <= 65535 && o.Weight <= 1000 &&
			(!o.Http3 || o.TlsName != "") && netpolicy.DNSName(o.Host) && (o.TlsName == "" || netpolicy.DNSName(o.TlsName))
	}
	legacy := site.GetHttpOrigin()
	if legacy != nil && !allowed(legacy) {
		return false
	}
	origins := site.GetOrigins()
	if len(origins) == 0 {
		return legacy != nil
	}
	if len(origins) > 8 {
		return false
	}
	for _, origin := range origins {
		if !allowed(origin) {
			return false
		}
	}
	return true
}
