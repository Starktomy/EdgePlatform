package singbox

import (
	"encoding/base64"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
)

var shadowsocksKeySizes = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
	"aes-128-gcm":             16,
	"aes-256-gcm":             32,
	"chacha20-ietf-poly1305":  32,
}

func init() { protocolHandlers["shadowsocks"] = shadowsocksHandler{} }

type shadowsocksHandler struct{}

func (shadowsocksHandler) Name() string { return "shadowsocks" }

func (shadowsocksHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (shadowsocksHandler) SupportsListenerTransport(t artifact.Listener_Transport) bool {
	return t == artifact.Listener_TCP || t == artifact.Listener_UDP
}

func (shadowsocksHandler) UpdatesSupported() bool { return true }

func (shadowsocksHandler) RegisterInbound(registry *inbound.Registry) {
	shadowsocks.RegisterInbound(registry)
}

func (shadowsocksHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "shadowsocks" || !in.RequireDisconnect || !in.RequireAccounting ||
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
	method := in.GetSingbox().GetMethod()
	size, ok := shadowsocksKeySizes[method]
	if !ok {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateMultiplexConfig(built, in.LinkTransport == "tcp") != nil {
		return ErrInvalid
	}
	options := built.Options
	if options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != "" || len(options.HTTPHost) != 0 ||
		options.AlterID != 0 || options.RealityPrivateKey != "" || len(options.RealityShortID) != 0 ||
		options.RealityHandshake != "" || options.RealityHandshakePort != 0 || options.RealityServerName != "" ||
		options.RealityMaxTimeDifference != "" || options.ECHKey != "" || options.KernelTx || options.KernelRx ||
		options.Obfs != "" || options.ObfsPassword != "" || options.UpMbps != 0 || options.DownMbps != 0 ||
		options.CongestionControl != "" || len(options.ALPN) != 0 || options.PaddingScheme != "" ||
		options.MieruTransport != "" || options.TrafficPattern != "" ||
		options.MasqueradeStatus != 0 || options.MasqueradeContentType != "" || options.MasqueradeContent != "" ||
		options.ShadowTLSHandshakeServer != "" || options.ZeroRTTHandshake {
		return ErrInvalid
	}
	if strings.HasPrefix(method, "2022-") {
		raw, err := base64.StdEncoding.DecodeString(options.ServerPassword)
		if err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != options.ServerPassword {
			return ErrInvalid
		}
	} else if options.ServerPassword != "" {
		return ErrInvalid
	}
	return nil
}

func (shadowsocksHandler) ValidateMaterial(in Inbound, raw []byte) ([]byte, error) {
	size, ok := shadowsocksKeySizes[in.Options.Method]
	if !ok || len(raw) != size {
		return nil, ErrInvalid
	}
	return append([]byte(nil), raw...), nil
}

func (shadowsocksHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	size, ok := shadowsocksKeySizes[in.Options.Method]
	if !ok {
		return nil, ErrInvalid
	}
	sorted := sortedUsers(users)
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "shadowsocks" || len(user.Material) != size {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{
			"name": user.Key, "password": base64.StdEncoding.EncodeToString(user.Material),
		})
	}
	base := map[string]any{
		"type": "shadowsocks", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"network": []string{in.Transport}, "method": in.Options.Method,
	}
	if len(rawUsers) == 0 {
		base["managed"] = true
	} else {
		base["users"] = rawUsers
	}
	if strings.HasPrefix(in.Options.Method, "2022-") {
		base["password"] = in.Options.ServerPassword
	}
	applyMultiplex(base, in)
	return base, nil
}

func (shadowsocksHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableShadowsocksInbound)
	if !ok {
		return ErrInvalid
	}
	size, ok := shadowsocksKeySizes[in.Options.Method]
	if !ok {
		return ErrInvalid
	}
	sorted := sortedUsers(users)
	next := make([]option.ShadowsocksUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "shadowsocks" || len(user.Material) != size {
			return ErrInvalid
		}
		next = append(next, option.ShadowsocksUser{
			Name: user.Key, Password: base64.StdEncoding.EncodeToString(user.Material),
		})
	}
	return updatable.UpdateUsersByOptions(next)
}
