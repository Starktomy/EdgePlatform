package singbox

import (
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/trojan"
)

func init() { protocolHandlers["trojan"] = trojanHandler{} }

type trojanHandler struct{}

func (trojanHandler) Name() string { return "trojan" }

func (trojanHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (trojanHandler) UpdatesSupported() bool { return false }

func (trojanHandler) RegisterInbound(registry *inbound.Registry) {
	trojan.RegisterInbound(registry)
}

func (trojanHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "trojan" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.FlowKey != "" {
		return ErrInvalid
	}
	switch in.LinkTransport {
	case "tcp", "ws", "grpc", "http", "httpupgrade":
	default:
		return ErrInvalid
	}
	switch in.SecurityMode {
	case "tls":
	case "reality":
		if in.LinkTransport != "tcp" && in.LinkTransport != "grpc" && in.LinkTransport != "http" {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateTLSConfig(built) != nil || validateMultiplexConfig(built, true) != nil {
		return ErrInvalid
	}
	if _, err := transportConfig(built); err != nil || !onlyTransportTLS(built, false, false) {
		return ErrInvalid
	}
	return nil
}

func (trojanHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	password, ok := canonicalPassword(raw)
	if !ok {
		return nil, ErrInvalid
	}
	return password, nil
}

func (trojanHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := sortedUsers(users)
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "trojan" {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{"name": user.Key, "password": string(user.Material)})
	}
	base := map[string]any{
		"type": "trojan", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"users": rawUsers,
	}
	if err := applyTransport(base, in); err != nil {
		return nil, err
	}
	if err := applyTLS(base, in, nil); err != nil {
		return nil, err
	}
	applyMultiplex(base, in)
	return base, nil
}

func (trojanHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.TrojanUser])
	if !ok {
		return ErrInvalid
	}
	sorted := sortedUsers(users)
	next := make([]option.TrojanUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "trojan" {
			return ErrInvalid
		}
		next = append(next, option.TrojanUser{Name: user.Key, Password: string(user.Material)})
	}
	return updatable.UpdateUsers(next)
}
