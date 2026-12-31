package singbox

import (
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing/common/auth"
)

func init() { protocolHandlers["naive"] = naiveHandler{} }

type naiveHandler struct{}

func (naiveHandler) Name() string { return "naive" }

func (naiveHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (naiveHandler) SupportsListenerTransport(t artifact.Listener_Transport) bool {
	return t == artifact.Listener_TCP || t == artifact.Listener_UDP
}

func (naiveHandler) UpdatesSupported() bool { return true }

func (naiveHandler) RegisterInbound(registry *inbound.Registry) {
	inbound.Register[naiveOptions](registry, "naive", newNaiveInbound)
}

func validNaiveCongestion(value string) bool {
	switch value {
	case "", "bbr", "cubic", "reno":
		return true
	default:
		return false
	}
}

func (naiveHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "naive" || !in.RequireDisconnect || !in.RequireAccounting ||
		in.SecurityMode != "tls" || in.FlowKey != "" || in.Listener == nil || len(in.SealedCertificateRef) != 32 {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || built.Options.KernelTx || built.Options.KernelRx ||
		validateTLSConfig(built) != nil || validateMultiplexConfig(built, false) != nil {
		return ErrInvalid
	}
	switch in.LinkTransport {
	case "tcp":
		if in.Listener.Transport != artifact.Listener_TCP || in.Udp {
			return ErrInvalid
		}
		if _, err := transportConfig(built); err != nil {
			return ErrInvalid
		}
	case "quic":
		if in.Listener.Transport != artifact.Listener_UDP || !in.Udp || !validNaiveCongestion(built.Options.CongestionControl) {
			return ErrInvalid
		}
		if !quicTransportFieldsEmpty(built.Options) {
			return ErrInvalid
		}
		built.Options.CongestionControl = ""
	default:
		return ErrInvalid
	}
	if !onlyTransportTLS(built, false, false) {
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

func naiveUsers(users []User) ([]naiveUser, error) {
	next := make([]naiveUser, 0, len(users))
	for _, user := range sortedUsers(users) {
		if user.Protocol != "naive" || user.Key == "" {
			return nil, ErrInvalid
		}
		username, password, ok := splitUserPassword(user.Material)
		if !ok {
			return nil, ErrInvalid
		}
		next = append(next, naiveUser{User: auth.User{Username: username, Password: password}, Owner: user.Key})
	}
	return next, nil
}

func (naiveHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	rawUsers, err := naiveUsers(users)
	if err != nil {
		return nil, err
	}
	network := "tcp"
	defaultALPN := []string{"h2", "http/1.1"}
	if in.Transport == "quic" {
		network = "udp"
		defaultALPN = []string{"h3"}
	} else if in.Transport != "tcp" || in.Options.CongestionControl != "" {
		return nil, ErrInvalid
	}
	base := map[string]any{
		"type": "naive", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"network": network, "users": rawUsers,
	}
	if in.Transport == "quic" && in.Options.CongestionControl != "" {
		base["quic_congestion_control"] = in.Options.CongestionControl
	} else if in.Transport == "tcp" {
		if err := applyTransport(base, in); err != nil {
			return nil, err
		}
	}
	if err := applyTLS(base, in, defaultALPN); err != nil {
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
	updatable, ok := existing.(adapter.UpdatableInbound[naiveUser])
	if !ok {
		return ErrInvalid
	}
	next, err := naiveUsers(users)
	if err != nil {
		return err
	}
	return updatable.UpdateUsers(next)
}
