package policy

import (
	"mime"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/contracts/netpolicy"
)

// SingBox114Capability is advertised only by workers built with all 1.14 extensions.
const SingBox114Capability = "singbox_v114"

// SingBox114Schema prevents an older worker from replaying a new manifest
// and silently ignoring security-critical protobuf fields.
const SingBox114Schema uint32 = 2

func ValidKernelTLS(p Profile) bool {
	if p.Security != "tls" || p.Transport != "tcp" || p.Flow != "" {
		return false
	}
	switch p.Protocol {
	case "vless", "vmess", "trojan", "anytls":
		return true
	}
	return false
}

func ValidMultiplex(p Profile) bool {
	if p.Flow != "" || p.Transport == "udp" || p.Transport == "quic" {
		return false
	}
	switch p.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "shadowtls":
		_, ok := HandlerFor(p)
		return ok
	}
	return false
}

func ValidBrutal(p Profile) bool {
	return p.Transport == "tcp" && ValidMultiplex(p)
}

// Masquerade contains public Hysteria2 HTTP response settings. Directory
// is a single site name relative to the worker's dedicated content root.
type Masquerade struct {
	Type, Directory, URL, Content, ContentType string
	Status                                     uint32
}

func (m Masquerade) Valid() bool {
	if m == (Masquerade{}) {
		return true
	}
	switch m.Type {
	case "", "string":
		if m.Directory != "" || m.URL != "" || m.Status == 0 && m.Content == "" ||
			m.Status != 0 && (m.Status < 200 || m.Status > 599) ||
			len(m.Content) > 4096 || !utf8.ValidString(m.Content) {
			return false
		}
		if m.ContentType != "" {
			if len(m.ContentType) > 128 || strings.IndexFunc(m.ContentType, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
				return false
			}
			if t, _, err := mime.ParseMediaType(m.ContentType); err != nil || !strings.Contains(t, "/") {
				return false
			}
		}
		return strings.IndexFunc(m.Content, func(r rune) bool {
			return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t'
		}) < 0
	case "file":
		if m.URL != "" || m.Status != 0 || m.Content != "" || m.ContentType != "" ||
			m.Directory == "" || len(m.Directory) > 64 {
			return false
		}
		for _, c := range m.Directory {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
		return true
	case "proxy":
		if m.Directory != "" || m.Status != 0 || m.Content != "" || m.ContentType != "" ||
			len(m.URL) > 1024 || strings.ContainsAny(m.URL, "?#\\ ") || !utf8.ValidString(m.URL) {
			return false
		}
		u, err := url.Parse(m.URL)
		return err == nil && u.Scheme == "https" && u.User == nil &&
			(u.Host == u.Hostname() || u.Host == u.Hostname()+":443") &&
			netpolicy.DNSName(strings.ToLower(u.Hostname())) &&
			!strings.ContainsRune(u.Path, '\\') && strings.IndexFunc(u.Path, unicode.IsControl) < 0
	default:
		return false
	}
}
