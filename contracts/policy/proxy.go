// Package policy defines admission constraints shared by control and data planes.
package policy

type Handler string

// MaxForwardAccounts bounds one local forward-proxy snapshot.
const MaxForwardAccounts = 4096

// MaxProxyPolicySources bounds signed source prefixes on the compiler and worker.
const MaxProxyPolicySources = 256

const (
	SingBox Handler = "singbox"
	Forward Handler = "forward"
)

// Profile is a normalized wire profile. An absent capability is never inferred.
type Profile struct {
	Protocol, Transport, Security, Flow       string
	UDP, RequireDisconnect, RequireAccounting bool
}

// HandlerFor returns eligibility, not proof of a tested core or a valid credential.
func HandlerFor(p Profile) (Handler, bool) {
	if p.Flow != "" && !(p.Protocol == "vless" && p.Transport == "tcp" &&
		(p.Security == "tls" || p.Security == "reality") && p.Flow == "xtls-rprx-vision") {
		return "", false
	}
	switch p.Protocol {
	case "http", "socks5":
		if p.Transport == "tcp" && (p.Security == "tls" || p.Security == "none") && (!p.UDP || p.Protocol == "socks5") {
			return Forward, true
		}
	case "vless", "vmess", "trojan":
		switch p.Transport {
		case "tcp", "ws", "grpc", "http", "httpupgrade":
			if p.Security == "tls" || (p.Security == "none" && p.Protocol != "trojan") ||
				(p.Security == "reality" && (p.Protocol == "vless" || p.Protocol == "trojan") &&
					(p.Transport == "tcp" || p.Transport == "grpc" || p.Transport == "http")) {
				return SingBox, true
			}
		}
	case "hysteria", "hysteria2", "tuic":
		if p.Transport == "quic" && p.Security == "tls" {
			return SingBox, true
		}
	case "anytls":
		if p.Transport == "tcp" && p.Security == "tls" {
			return SingBox, true
		}
	case "naive":
		if (p.Transport == "tcp" || p.Transport == "quic") && p.Security == "tls" {
			return SingBox, true
		}
	case "shadowsocks", "mieru":
		if (p.Transport == "tcp" || p.Transport == "udp") && p.Security == "native" {
			return SingBox, true
		}
	case "shadowtls":
		if p.Transport == "tcp" && p.Security == "native" {
			return SingBox, true
		}
	}
	return "", false
}
