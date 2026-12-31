package singbox

import (
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vmess"
)

func init() { protocolHandlers["vmess"] = vmessHandler{} }

type vmessHandler struct{}

func (vmessHandler) Name() string { return "vmess" }

func (vmessHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (vmessHandler) UpdatesSupported() bool { return false }

func (vmessHandler) RegisterInbound(registry *inbound.Registry) {
	vmess.RegisterInbound(registry)
}

func (vmessHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "vmess" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.FlowKey != "" || (in.SecurityMode != "none" && in.SecurityMode != "tls") {
		return ErrInvalid
	}
	switch in.LinkTransport {
	case "tcp", "ws", "grpc", "http", "httpupgrade":
	default:
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateTLSConfig(built) != nil || validateMultiplexConfig(built, true) != nil || in.GetSingbox().GetAlterId() > 65535 {
		return ErrInvalid
	}
	if _, err := transportConfig(built); err != nil || !onlyTransportTLS(built, true, false) {
		return ErrInvalid
	}
	return nil
}

func (vmessHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	uuid, ok := canonicalLowerUUID(raw)
	if !ok {
		return nil, ErrInvalid
	}
	return uuid, nil
}

func (vmessHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := sortedUsers(users)
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "vmess" {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{
			"name": user.Key, "uuid": string(user.Material), "alterId": int(in.Options.AlterID),
		})
	}
	base := map[string]any{
		"type": "vmess", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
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

func (vmessHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.VMessUser])
	if !ok {
		return ErrInvalid
	}
	sorted := sortedUsers(users)
	next := make([]option.VMessUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "vmess" {
			return ErrInvalid
		}
		next = append(next, option.VMessUser{Name: user.Key, UUID: string(user.Material), AlterId: int(in.Options.AlterID)})
	}
	return updatable.UpdateUsers(next)
}
