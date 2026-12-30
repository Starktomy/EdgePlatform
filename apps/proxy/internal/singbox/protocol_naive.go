package singbox

import (
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing/common/auth"
)

func init() { protocolHandlers["naive"] = naiveHandler{} }

type naiveHandler struct{}

func (naiveHandler) Name() string { return "naive" }

func (naiveHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (naiveHandler) UpdatesSupported() bool { return false }

func (naiveHandler) RegisterInbound(registry *inbound.Registry) {
	naive.RegisterInbound(registry)
}

func (naiveHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "naive" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.SecurityMode != "tls" || in.LinkTransport != "tcp" || in.FlowKey != "" {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateTLSConfig(built) != nil {
		return ErrInvalid
	}
	if _, err := transportConfig(built); err != nil || !onlyTransportTLS(built, false, false) {
		return ErrInvalid
	}
	return nil
}

func (naiveHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	username, password, ok := splitUserPassword(raw)
	if !ok || username == "" || password == "" {
		return nil, ErrInvalid
	}
	return []byte(username + "\n" + password), nil
}

func (naiveHandler) Login(_ Inbound, raw []byte) string {
	username, _, ok := splitUserPassword(raw)
	if !ok {
		return ""
	}
	return username
}

func (naiveHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := sortedUsers(users)
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "naive" {
			return nil, ErrInvalid
		}
		username, password, ok := splitUserPassword(user.Material)
		if !ok {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{"username": username, "password": password})
	}
	base := map[string]any{
		"type": "naive", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"network": "tcp", "users": rawUsers,
	}
	if err := applyTransport(base, in); err != nil {
		return nil, err
	}
	if err := applyTLS(base, in, nil); err != nil {
		return nil, err
	}
	return base, nil
}

func (naiveHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[auth.User])
	if !ok {
		return ErrInvalid
	}
	sorted := sortedUsers(users)
	next := make([]auth.User, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "naive" {
			return ErrInvalid
		}
		username, password, ok := splitUserPassword(user.Material)
		if !ok {
			return ErrInvalid
		}
		next = append(next, auth.User{Username: username, Password: password})
	}
	return updatable.UpdateUsers(next)
}
