package singbox

import (
	"encoding/base64"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
)

func init() { protocolHandlers["shadowtls"] = shadowtlsHandler{} }

type shadowtlsHandler struct{}

func (shadowtlsHandler) Name() string { return "shadowtls" }

func (shadowtlsHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (shadowtlsHandler) UpdatesSupported() bool { return false }

func (shadowtlsHandler) RegisterInbound(registry *inbound.Registry) {
	inbound.Register[shadowTLSOptions](registry, "shadowtls", newShadowTLSInbound)
}

func splitShadowTLSMaterial(raw []byte, size int) (string, []byte, bool) {
	parts := strings.Split(string(raw), "\n")
	if len(parts) != 2 {
		return "", nil, false
	}
	stlsPass, ok := canonicalPassword([]byte(parts[0]))
	if !ok {
		return "", nil, false
	}
	ssKey, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || len(ssKey) != size || base64.StdEncoding.EncodeToString(ssKey) != parts[1] {
		return "", nil, false
	}
	return string(stlsPass), ssKey, true
}

func (shadowtlsHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "shadowtls" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.LinkTransport != "tcp" || in.SecurityMode != "native" || in.FlowKey != "" ||
		in.Listener == nil || in.Listener.Transport != artifact.Listener_TCP {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateMultiplexConfig(built, true) != nil {
		return ErrInvalid
	}
	options := built.Options
	size, ok := shadowsocksKeySizes[options.Method]
	if !ok || !netpolicy.DNSName(strings.ToLower(options.ShadowTLSHandshakeServer)) {
		return ErrInvalid
	}
	if options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != "" || len(options.HTTPHost) != 0 ||
		options.AlterID != 0 || options.RealityPrivateKey != "" || len(options.RealityShortID) != 0 ||
		options.RealityHandshake != "" || options.RealityHandshakePort != 0 || options.RealityServerName != "" ||
		options.RealityMaxTimeDifference != "" || options.ECHKey != "" || options.KernelTx || options.KernelRx ||
		options.Obfs != "" || options.ObfsPassword != "" || options.UpMbps != 0 || options.DownMbps != 0 ||
		options.CongestionControl != "" || len(options.ALPN) != 0 || options.PaddingScheme != "" ||
		options.MieruTransport != "" || options.TrafficPattern != "" ||
		options.MasqueradeStatus != 0 || options.MasqueradeContentType != "" || options.MasqueradeContent != "" ||
		options.ZeroRTTHandshake {
		return ErrInvalid
	}
	if strings.HasPrefix(options.Method, "2022-") {
		raw, err := base64.StdEncoding.DecodeString(options.ServerPassword)
		if err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != options.ServerPassword {
			return ErrInvalid
		}
	} else if options.ServerPassword != "" {
		return ErrInvalid
	}
	return nil
}

func (shadowtlsHandler) ValidateMaterial(in Inbound, raw []byte) ([]byte, error) {
	size, ok := shadowsocksKeySizes[in.Options.Method]
	if !ok {
		return nil, ErrInvalid
	}
	stlsPass, ssKey, ok := splitShadowTLSMaterial(raw, size)
	if !ok {
		return nil, ErrInvalid
	}
	return []byte(stlsPass + "\n" + base64.StdEncoding.EncodeToString(ssKey)), nil
}

func (shadowtlsHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	size, ok := shadowsocksKeySizes[in.Options.Method]
	if !ok || len(users) == 0 || !netpolicy.DNSName(strings.ToLower(in.Options.ShadowTLSHandshakeServer)) {
		return nil, ErrInvalid
	}
	sorted := sortedUsers(users)
	stlsUsers := make([]option.ShadowTLSUser, 0, len(sorted))
	ssUsers := make([]option.ShadowsocksUser, 0, len(sorted))
	seenOuter := make(map[string]bool, len(users))
	seenInner := make(map[string]bool, len(users))
	for i, user := range sorted {
		if user.Protocol != "shadowtls" || user.Key == "" || i > 0 && user.Key == sorted[i-1].Key {
			return nil, ErrInvalid
		}
		stlsPass, ssKey, ok := splitShadowTLSMaterial(user.Material, size)
		ssPass := base64.StdEncoding.EncodeToString(ssKey)
		if !ok || seenOuter[stlsPass] || seenInner[ssPass] {
			return nil, ErrInvalid
		}
		seenOuter[stlsPass], seenInner[ssPass] = true, true
		stlsUsers = append(stlsUsers, option.ShadowTLSUser{Name: user.Key, Password: stlsPass})
		ssUsers = append(ssUsers, option.ShadowsocksUser{Name: user.Key, Password: ssPass})
	}
	inner := map[string]any{"network": "tcp", "method": in.Options.Method, "users": ssUsers}
	if strings.HasPrefix(in.Options.Method, "2022-") {
		inner["password"] = in.Options.ServerPassword
	}
	applyMultiplex(inner, in)
	return map[string]any{
		"type":        "shadowtls",
		"tag":         in.Tag,
		"listen":      "127.0.0.1",
		"listen_port": in.Port,
		"version":     3,
		"strict_mode": true,
		"users":       stlsUsers,
		"handshake": map[string]any{
			"server":      strings.ToLower(in.Options.ShadowTLSHandshakeServer),
			"server_port": uint32(443),
			"detour":      publicOutboundTag,
		},
		"inner": inner,
	}, nil
}

func (shadowtlsHandler) UpdateUsers(adapter.InboundManager, Inbound, []User) error {
	return ErrInvalid
}
