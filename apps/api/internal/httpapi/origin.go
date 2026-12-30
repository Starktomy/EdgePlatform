package httpapi

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// RequestOrigin is shared by health probes, site routing and CSRF checks.
// A missing configured origin delegates virtual host selection to an
// explicitly trusted HTTPS ingress. Never trust a client-supplied Forwarded,
// X-Forwarded-Host or Origin header to choose the expected web origin.
func RequestOrigin(r *http.Request, configured string, tlsEnabled bool, proxies []netip.Addr) string {
	if r.TLS == nil {
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		proto := r.Header.Values("X-Forwarded-Proto")
		if tlsEnabled || err != nil || !slices.Contains(proxies, peer.Addr().Unmap()) ||
			len(proto) != 1 || !strings.EqualFold(strings.TrimSpace(proto[0]), "https") {
			return ""
		}
	}
	if configured != "" {
		if strings.EqualFold(r.Host, strings.TrimPrefix(configured, "https://")) {
			return configured
		}
		return ""
	}
	if tlsEnabled || r.TLS != nil || r.URL.IsAbs() {
		return ""
	}
	authority := strings.ToLower(r.Host)
	host, suffix := authority, ""
	if strings.Contains(authority, ":") && !strings.HasSuffix(authority, "]") {
		h, port, err := net.SplitHostPort(authority)
		n, parseErr := strconv.ParseUint(port, 10, 16)
		if err != nil || parseErr != nil || n == 0 || strconv.FormatUint(n, 10) != port || net.JoinHostPort(h, port) != authority {
			return ""
		}
		host = h
		if n != 443 {
			suffix = ":" + port
		}
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
		if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
			return ""
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() {
			return ""
		}
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) == 0 || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
			return ""
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return ""
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return ""
				}
			}
		}
	}
	return "https://" + host + suffix
}
