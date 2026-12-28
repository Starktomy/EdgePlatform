package singbox

import (
	"encoding/base64"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"unicode"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

type multiTransportHandler interface {
	SupportsListenerTransport(artifact.Listener_Transport) bool
}

func listenerTransportSupported(handler ProtocolHandler, transport artifact.Listener_Transport) bool {
	if multi, ok := handler.(multiTransportHandler); ok {
		return multi.SupportsListenerTransport(transport)
	}
	return transport == handler.ListenerTransport()
}

func validInboundPath(value string) bool {
	return len(value) >= 1 && len(value) <= 256 && strings.HasPrefix(value, "/") &&
		!strings.ContainsAny(value, "\\?#\r\n\x00") &&
		strings.IndexFunc(value, unicode.IsControl) < 0
}

func inboundFromProto(in *artifact.Inbound) (Inbound, error) {
	if in == nil || len(in.EndpointId) != 16 || len(in.RealmId) != 16 || in.Listener == nil ||
		in.Listener.Port == 0 || in.Listener.Port > 65535 {
		return Inbound{}, ErrInvalid
	}
	var endpoint, realm [16]byte
	copy(endpoint[:], in.EndpointId)
	copy(realm[:], in.RealmId)
	return Inbound{
		EndpointID: endpoint, Tag: "singbox-" + hex.EncodeToString(endpoint[:]), RealmID: realm,
		Port: uint16(in.Listener.Port), Protocol: in.Protocol, Transport: in.LinkTransport,
		Security: in.SecurityMode, Flow: in.FlowKey, Options: inboundOptionsFromProto(in.GetSingbox()),
	}, nil
}

func validServiceName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, runeValue := range value {
		if !(runeValue >= 'a' && runeValue <= 'z') && !(runeValue >= 'A' && runeValue <= 'Z') &&
			!(runeValue >= '0' && runeValue <= '9') && runeValue != '.' && runeValue != '_' && runeValue != '-' {
			return false
		}
	}
	return true
}

func validTransportHost(value string) bool {
	if len(value) == 0 || len(value) > 253 || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "/\\?#@ \t\r\n") || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	host := value
	if parsed, _, err := net.SplitHostPort(value); err == nil {
		host = parsed
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	if strings.ContainsAny(host, "[]:") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func validHTTPHosts(values []string) bool {
	if len(values) > 8 {
		return false
	}
	for _, value := range values {
		if !validTransportHost(value) {
			return false
		}
	}
	return true
}

func transportConfig(in Inbound) (map[string]any, error) {
	options := in.Options
	switch in.Transport {
	case "tcp":
		if options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != "" || len(options.HTTPHost) != 0 {
			return nil, ErrInvalid
		}
		return nil, nil
	case "ws":
		if !validInboundPath(options.WSPath) || options.GRPCService != "" || options.HTTPPath != "" ||
			!validHTTPHosts(options.HTTPHost) {
			return nil, ErrInvalid
		}
		transport := map[string]any{"type": "ws", "path": options.WSPath}
		if len(options.HTTPHost) != 0 {
			transport["headers"] = map[string][]string{"Host": append([]string(nil), options.HTTPHost...)}
		}
		return transport, nil
	case "grpc":
		if !validServiceName(options.GRPCService) || options.WSPath != "" || options.HTTPPath != "" || len(options.HTTPHost) != 0 {
			return nil, ErrInvalid
		}
		return map[string]any{"type": "grpc", "service_name": options.GRPCService}, nil
	case "httpupgrade":
		if !validInboundPath(options.HTTPPath) || options.GRPCService != "" || options.WSPath != "" ||
			len(options.HTTPHost) > 1 || !validHTTPHosts(options.HTTPHost) {
			return nil, ErrInvalid
		}
		transport := map[string]any{"type": "httpupgrade", "path": options.HTTPPath}
		if len(options.HTTPHost) == 1 {
			transport["host"] = options.HTTPHost[0]
		}
		return transport, nil
	case "http":
		if !validInboundPath(options.HTTPPath) || options.WSPath != "" || options.GRPCService != "" ||
			len(options.HTTPHost) > 1 || !validHTTPHosts(options.HTTPHost) {
			return nil, ErrInvalid
		}
		transport := map[string]any{"type": "http", "path": options.HTTPPath}
		if len(options.HTTPHost) == 1 {
			transport["host"] = options.HTTPHost[0]
		}
		return transport, nil
	default:
		return nil, ErrInvalid
	}
}

func validALPN(values []string) bool {
	if len(values) > 8 {
		return false
	}
	for _, value := range values {
		if len(value) == 0 || len(value) > 32 {
			return false
		}
		for _, c := range value {
			if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func validateTLSConfig(in Inbound) error {
	if !validALPN(in.Options.ALPN) {
		return ErrInvalid
	}
	switch in.Security {
	case "none", "native":
		if len(in.Options.ALPN) != 0 || in.Options.RealityPrivateKey != "" || len(in.Options.RealityShortID) != 0 ||
			in.Options.RealityHandshake != "" || in.Options.RealityHandshakePort != 0 || in.Options.RealityServerName != "" {
			return ErrInvalid
		}
		return nil
	case "tls":
		if in.Options.RealityPrivateKey != "" || len(in.Options.RealityShortID) != 0 ||
			in.Options.RealityHandshake != "" || in.Options.RealityHandshakePort != 0 || in.Options.RealityServerName != "" {
			return ErrInvalid
		}
		return nil
	case "reality":
		if in.Protocol != "vless" || in.Transport != "tcp" {
			return ErrInvalid
		}
		key, err := base64.RawURLEncoding.DecodeString(in.Options.RealityPrivateKey)
		if err != nil || len(key) != 32 || len(in.Options.RealityShortID) == 0 || len(in.Options.RealityShortID) > 16 {
			return ErrInvalid
		}
		for _, value := range in.Options.RealityShortID {
			raw, err := hex.DecodeString(value)
			if err != nil || len(raw) == 0 || len(raw) > 16 {
				return ErrInvalid
			}
		}
		if in.Options.RealityHandshakePort > 65535 ||
			(in.Options.RealityHandshakePort != 0 && in.Options.RealityHandshake == "") ||
			(in.Options.RealityHandshake != "" && !validTransportHost(in.Options.RealityHandshake)) {
			return ErrInvalid
		}
		if in.Options.RealityServerName != "" && !validTransportHost(in.Options.RealityServerName) {
			return ErrInvalid
		}
		return nil
	default:
		return ErrInvalid
	}
}

func applyTransport(base map[string]any, in Inbound) error {
	transport, err := transportConfig(in)
	if err != nil {
		return err
	}
	if transport != nil {
		base["transport"] = transport
	}
	return nil
}

func applyTLS(base map[string]any, in Inbound, defaultALPN []string) error {
	if err := validateTLSConfig(in); err != nil {
		return err
	}
	switch in.Security {
	case "none", "native":
		return nil
	case "tls":
		if in.CertPath == "" || in.KeyPath == "" {
			return ErrInvalid
		}
		tlsOptions := map[string]any{
			"enabled": true, "certificate_path": in.CertPath, "key_path": in.KeyPath,
		}
		alpn := append([]string(nil), in.Options.ALPN...)
		if len(alpn) == 0 {
			alpn = append([]string(nil), defaultALPN...)
		}
		if len(alpn) != 0 {
			tlsOptions["alpn"] = alpn
		}
		base["tls"] = tlsOptions
		return nil
	case "reality":
		reality := map[string]any{
			"enabled": true, "private_key": in.Options.RealityPrivateKey,
			"short_id": append([]string(nil), in.Options.RealityShortID...),
		}
		tlsOptions := map[string]any{"enabled": true, "reality": reality}
		if in.Options.RealityHandshake != "" {
			server := in.Options.RealityHandshake
			port := in.Options.RealityHandshakePort
			if host, parsed, err := net.SplitHostPort(server); err == nil {
				n, parseErr := strconv.ParseUint(parsed, 10, 16)
				if parseErr != nil || n == 0 {
					return ErrInvalid
				}
				server, port = host, uint32(n)
			}
			if port == 0 {
				port = 443
			}
			if port > 65535 || !validTransportHost(server) {
				return ErrInvalid
			}
			reality["handshake"] = map[string]any{"server": server, "server_port": port}
		}
		if in.Options.RealityServerName != "" {
			tlsOptions["server_name"] = in.Options.RealityServerName
		}
		if len(in.Options.ALPN) != 0 {
			tlsOptions["alpn"] = append([]string(nil), in.Options.ALPN...)
		}
		base["tls"] = tlsOptions
		return nil
	default:
		return ErrInvalid
	}
}
