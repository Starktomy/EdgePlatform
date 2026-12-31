package singbox

import (
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
)

func init() { protocolHandlers["anytls"] = anyTLSHandler{} }

type anyTLSHandler struct{}

func (anyTLSHandler) Name() string { return "anytls" }

func (anyTLSHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (anyTLSHandler) UpdatesSupported() bool { return true }

func (anyTLSHandler) RegisterInbound(registry *inbound.Registry) {
	anytls.RegisterInbound(registry)
}

func (anyTLSHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "anytls" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.SecurityMode != "tls" || in.LinkTransport != "tcp" || in.FlowKey != "" {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateTLSConfig(built) != nil || validateMultiplexConfig(built, false) != nil {
		return ErrInvalid
	}
	if _, err := transportConfig(built); err != nil || !onlyTransportTLS(built, false, true) {
		return ErrInvalid
	}
	if len(built.Options.PaddingScheme) > 4096 || strings.ContainsRune(built.Options.PaddingScheme, 0) {
		return ErrInvalid
	}
	return nil
}

func (anyTLSHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	password, ok := canonicalPassword(raw)
	if !ok {
		return nil, ErrInvalid
	}
	return password, nil
}

func (anyTLSHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := sortedUsers(users)
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "anytls" {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{"name": user.Key, "password": string(user.Material)})
	}
	base := map[string]any{
		"type": "anytls", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"users": rawUsers,
	}
	if in.Options.PaddingScheme != "" {
		base["padding_scheme"] = in.Options.PaddingScheme
	}
	if err := applyTransport(base, in); err != nil {
		return nil, err
	}
	if err := applyTLS(base, in, nil); err != nil {
		return nil, err
	}
	return base, nil
}

func (anyTLSHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.AnyTLSUser])
	if !ok {
		return ErrInvalid
	}
	sorted := sortedUsers(users)
	next := make([]option.AnyTLSUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "anytls" {
			return ErrInvalid
		}
		next = append(next, option.AnyTLSUser{Name: user.Key, Password: string(user.Material)})
	}
	return updatable.UpdateUsers(next)
}
