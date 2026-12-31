package singbox

import (
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/enfein/mieru/v3/apis/trafficpattern"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func init() { protocolHandlers["mieru"] = mieruHandler{} }

type mieruHandler struct{}

func (mieruHandler) Name() string { return "mieru" }

func (mieruHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (mieruHandler) SupportsListenerTransport(t artifact.Listener_Transport) bool {
	return t == artifact.Listener_TCP || t == artifact.Listener_UDP
}

func (mieruHandler) UpdatesSupported() bool { return false }

func (mieruHandler) RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.MieruInboundOptions](registry, C.TypeMieru, newMieruInbound)
}

func (mieruHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "mieru" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.SecurityMode != "native" || in.FlowKey != "" || in.Listener == nil {
		return ErrInvalid
	}
	if in.LinkTransport != "tcp" && in.LinkTransport != "udp" {
		return ErrInvalid
	}
	if in.LinkTransport == "tcp" && in.Listener.Transport != artifact.Listener_TCP ||
		in.LinkTransport == "udp" && in.Listener.Transport != artifact.Listener_UDP {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateMultiplexConfig(built, false) != nil {
		return ErrInvalid
	}
	options := built.Options
	if options.MieruTransport != "" && options.MieruTransport != strings.ToUpper(in.LinkTransport) {
		return ErrInvalid
	}
	if len(options.TrafficPattern) > 512 || strings.ContainsAny(options.TrafficPattern, "\r\n") ||
		options.Method != "" || options.ServerPassword != "" || options.AlterID != 0 ||
		options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != "" || len(options.HTTPHost) != 0 ||
		options.RealityPrivateKey != "" || len(options.RealityShortID) != 0 || options.RealityHandshake != "" ||
		options.RealityHandshakePort != 0 || options.RealityServerName != "" || options.RealityMaxTimeDifference != "" ||
		options.ECHKey != "" || options.KernelTx || options.KernelRx ||
		options.Obfs != "" || options.ObfsPassword != "" || options.UpMbps != 0 || options.DownMbps != 0 ||
		options.CongestionControl != "" || len(options.ALPN) != 0 || options.PaddingScheme != "" ||
		options.MasqueradeStatus != 0 || options.MasqueradeContentType != "" || options.MasqueradeContent != "" ||
		options.ShadowTLSHandshakeServer != "" || options.ZeroRTTHandshake {
		return ErrInvalid
	}
	// Validate even when this snapshot has no credentials for the listener.
	if options.TrafficPattern != "" {
		pattern, err := trafficpattern.Decode(options.TrafficPattern)
		if err != nil || trafficpattern.Validate(pattern) != nil {
			return ErrInvalid
		}
	}
	return nil
}

func (mieruHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	username, password, ok := splitUserPassword(raw)
	if !ok || username == "" || password == "" {
		return nil, ErrInvalid
	}
	return []byte(username + "\n" + password), nil
}

func (mieruHandler) Login(_ Inbound, raw []byte) string {
	username, _, ok := splitUserPassword(raw)
	if !ok {
		return ""
	}
	return username
}

func (mieruHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := sortedUsers(users)
	if len(sorted) == 0 {
		return nil, ErrInvalid
	}
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "mieru" {
			return nil, ErrInvalid
		}
		username, password, ok := splitUserPassword(user.Material)
		if !ok {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{"name": username, "password": password})
	}
	transport := in.Options.MieruTransport
	if transport == "" {
		transport = strings.ToUpper(in.Transport)
	}
	base := map[string]any{
		"type": "mieru", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"transport": transport, "users": rawUsers,
	}
	if in.Options.TrafficPattern != "" {
		base["traffic_pattern"] = in.Options.TrafficPattern
	}
	return base, nil
}

func (mieruHandler) UpdateUsers(adapter.InboundManager, Inbound, []User) error {
	return ErrInvalid
}
