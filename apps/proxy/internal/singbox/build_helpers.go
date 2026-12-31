package singbox

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"strings"
	"time"
	"unicode"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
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
	options := inboundOptionsFromProto(in.GetSingbox())
	if m := options.masquerade(); m != (policy.Masquerade{}) && (in.Protocol != "hysteria2" || !m.Valid()) {
		return Inbound{}, ErrInvalid
	}
	var endpoint, realm [16]byte
	copy(endpoint[:], in.EndpointId)
	copy(realm[:], in.RealmId)
	return Inbound{
		EndpointID: endpoint, Tag: "singbox-" + hex.EncodeToString(endpoint[:]), RealmID: realm,
		Port: uint16(in.Listener.Port), Protocol: in.Protocol, Transport: in.LinkTransport,
		Security: in.SecurityMode, Flow: in.FlowKey, Options: options,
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

func (in Inbound) profile() policy.Profile {
	return policy.Profile{Protocol: in.Protocol, Transport: in.Transport, Security: in.Security, Flow: in.Flow}
}

func validateTLSConfig(in Inbound) error {
	if !validALPN(in.Options.ALPN) {
		return ErrInvalid
	}
	if in.Options.ECHKey != "" {
		if in.Security != "tls" || len(in.Options.ECHKey) > 4096 {
			return ErrInvalid
		}
		block, rest := pem.Decode([]byte(in.Options.ECHKey))
		if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "ECH KEYS" {
			return ErrInvalid
		}
	}
	if in.Options.KernelTx || in.Options.KernelRx {
		if !policy.ValidKernelTLS(in.profile()) || in.Options.MultiplexEnabled {
			return ErrInvalid
		}
	}
	if in.Options.RealityMaxTimeDifference != "" {
		if in.Security != "reality" {
			return ErrInvalid
		}
		d, err := time.ParseDuration(in.Options.RealityMaxTimeDifference)
		if err != nil || d < time.Second || d > 5*time.Minute {
			return ErrInvalid
		}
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
		if (in.Protocol != "vless" && in.Protocol != "trojan") ||
			(in.Transport != "tcp" && in.Transport != "grpc" && in.Transport != "http") {
			return ErrInvalid
		}
		key, err := base64.RawURLEncoding.DecodeString(in.Options.RealityPrivateKey)
		if err != nil || len(key) != 32 || len(in.Options.RealityShortID) == 0 || len(in.Options.RealityShortID) > 16 {
			return ErrInvalid
		}
		for _, value := range in.Options.RealityShortID {
			raw, err := hex.DecodeString(value)
			if err != nil || len(raw) == 0 || len(raw) > 8 {
				return ErrInvalid
			}
		}
		name := strings.ToLower(in.Options.RealityServerName)
		target := strings.ToLower(in.Options.RealityHandshake)
		if !netpolicy.DNSName(name) || (target != name && target != name+":443") ||
			(in.Options.RealityHandshakePort != 0 && in.Options.RealityHandshakePort != 443) {
			return ErrInvalid
		}
		return nil
	default:
		return ErrInvalid
	}
}

func validateMultiplexConfig(in Inbound, allowed bool) error {
	o := in.Options
	if !allowed {
		if o.MultiplexEnabled || o.MultiplexPadding || o.BrutalEnabled || o.BrutalUpMbps != 0 || o.BrutalDownMbps != 0 {
			return ErrInvalid
		}
		return nil
	}
	if !o.MultiplexEnabled {
		if o.MultiplexPadding || o.BrutalEnabled || o.BrutalUpMbps != 0 || o.BrutalDownMbps != 0 {
			return ErrInvalid
		}
		return nil
	}
	if !policy.ValidMultiplex(in.profile()) || o.KernelTx || o.KernelRx {
		return ErrInvalid
	}
	if o.BrutalEnabled {
		if !policy.ValidBrutal(in.profile()) ||
			o.BrutalUpMbps == 0 || o.BrutalUpMbps > 1_000_000 || o.BrutalDownMbps == 0 || o.BrutalDownMbps > 1_000_000 {
			return ErrInvalid
		}
	} else if o.BrutalUpMbps != 0 || o.BrutalDownMbps != 0 {
		return ErrInvalid
	}
	return nil
}

func applyMultiplex(base map[string]any, in Inbound) {
	if !in.Options.MultiplexEnabled {
		return
	}
	mux := map[string]any{"enabled": true}
	if in.Options.MultiplexPadding {
		mux["padding"] = true
	}
	if in.Options.BrutalEnabled {
		mux["brutal"] = map[string]any{
			"enabled": true, "up_mbps": in.Options.BrutalUpMbps, "down_mbps": in.Options.BrutalDownMbps,
		}
	}
	base["multiplex"] = mux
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
		if in.Options.ECHKey != "" {
			tlsOptions["ech"] = map[string]any{"enabled": true, "key": []string{in.Options.ECHKey}}
		}
		if in.Options.KernelTx {
			tlsOptions["kernel_tx"] = true
		}
		if in.Options.KernelRx {
			tlsOptions["kernel_rx"] = true
		}
		base["tls"] = tlsOptions
		return nil
	case "reality":
		reality := map[string]any{
			"enabled": true, "private_key": in.Options.RealityPrivateKey,
			"short_id": append([]string(nil), in.Options.RealityShortID...),
		}
		if in.Options.RealityMaxTimeDifference != "" {
			reality["max_time_difference"] = in.Options.RealityMaxTimeDifference
		}
		tlsOptions := map[string]any{"enabled": true, "reality": reality}
		// sing-box uses a separate dialer for the handshake. Force that
		// dialer through the same public-only outbound as user traffic.
		reality["handshake"] = map[string]any{
			"server": in.Options.RealityServerName, "server_port": uint32(443), "detour": publicOutboundTag,
		}
		tlsOptions["server_name"] = in.Options.RealityServerName
		if len(in.Options.ALPN) != 0 {
			tlsOptions["alpn"] = append([]string(nil), in.Options.ALPN...)
		}
		base["tls"] = tlsOptions
		return nil
	default:
		return ErrInvalid
	}
}
