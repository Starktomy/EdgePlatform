package singbox

import (
	"sort"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/vless"
)

// ProtocolHandler is the seam for adding another sing-box protocol without
// changing the artifact parser, lifecycle, checkpoint, or connection tracker.
// A handler owns only protocol validation, local server options, and hot user
// updates; listener, TLS material, revocation, and accounting stay generic.
type ProtocolHandler interface {
	Name() string
	RegisterInbound(*inbound.Registry)
	ListenerTransport() artifact.Listener_Transport
	ValidateInbound(*artifact.Inbound) error
	ValidateMaterial(Inbound, []byte) ([]byte, error)
	UpdatesSupported() bool
	BuildInbound(Inbound, []User) (map[string]any, error)
	UpdateUsers(adapter.InboundManager, Inbound, []User) error
}

var protocolHandlers = map[string]ProtocolHandler{
	"vless": vlessHandler{},
}

var plannedProtocols = []string{
	"shadowsocks", "shadowtls", "vmess", "trojan", "hysteria", "hysteria2", "tuic", "naive", "anytls", "mieru",
}

func ProtocolHandlerFor(name string) (ProtocolHandler, bool) {
	handler, ok := protocolHandlers[name]
	return handler, ok
}

// SupportedProtocols returns only implementations registered in this build.
// Capabilities must never advertise intentionally planned protocols.
func SupportedProtocols() []string {
	names := make([]string, 0, len(protocolHandlers))
	for name := range protocolHandlers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// PlannedProtocols documents the sing-box protocol matrix that handlers can
// cover later. Transports supported only by a different core are deliberately
// excluded by contracts/policy.HandlerFor and never appear in this list.
func PlannedProtocols() []string {
	return append([]string(nil), plannedProtocols...)
}

// ExtendedBuild matches the release tags. Kernel module availability
// is verified separately for each snapshot requesting acceleration.
const ExtendedBuild = RealitySupported && KernelTLSBuilt

type rawUser struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
	Flow string `json:"flow,omitempty"`
}

type vlessHandler struct{}

func (vlessHandler) Name() string { return "vless" }

func (vlessHandler) UpdatesSupported() bool { return true }

func (vlessHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_TCP
}

func (vlessHandler) RegisterInbound(registry *inbound.Registry) {
	vless.RegisterInbound(registry)
}

func (vlessHandler) ValidateInbound(in *artifact.Inbound) error {
	if in == nil || in.Protocol != "vless" || !in.RequireDisconnect || !in.RequireAccounting ||
		(in.SecurityMode != "none" && in.SecurityMode != "tls" && in.SecurityMode != "reality") {
		return ErrInvalid
	}
	switch in.LinkTransport {
	case "tcp", "ws", "grpc", "http", "httpupgrade":
	default:
		return ErrInvalid
	}
	if in.SecurityMode == "reality" && in.LinkTransport != "tcp" && in.LinkTransport != "grpc" && in.LinkTransport != "http" {
		return ErrInvalid
	}
	if in.FlowKey != "" && (in.LinkTransport != "tcp" || (in.SecurityMode != "tls" && in.SecurityMode != "reality") || in.FlowKey != "xtls-rprx-vision") {
		return ErrInvalid
	}
	built, err := inboundFromProto(in)
	if err != nil || validateTLSConfig(built) != nil || validateMultiplexConfig(built, true) != nil {
		return ErrInvalid
	}
	if _, err := transportConfig(built); err != nil {
		return ErrInvalid
	}
	if o := in.GetSingbox(); o != nil && (o.Method != "" || o.ServerPassword != "" || o.AlterId != 0 ||
		o.Obfs != "" || o.ObfsPassword != "" || o.UpMbps != 0 || o.DownMbps != 0 ||
		o.CongestionControl != "" || o.PaddingScheme != "" || o.MieruTransport != "" || o.TrafficPattern != "" ||
		o.MasqueradeStatus != 0 || o.MasqueradeContentType != "" || o.MasqueradeContent != "" ||
		o.ShadowtlsHandshakeServer != "" || o.ZeroRttHandshake) {
		return ErrInvalid
	}
	return nil
}

func (vlessHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	uuid, ok := canonicalLowerUUID(raw)
	if !ok {
		return nil, ErrInvalid
	}
	return []byte(uuid), nil
}

func (vlessHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted := append([]User(nil), users...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	rawUsers := make([]rawUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "vless" {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, rawUser{Name: user.Key, UUID: string(user.Material), Flow: in.Flow})
	}
	base := map[string]any{
		"type": "vless", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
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

func (vlessHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.VLESSUser])
	if !ok {
		return ErrInvalid
	}
	sorted := append([]User(nil), users...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	next := make([]option.VLESSUser, 0, len(sorted))
	for _, user := range sorted {
		if user.Protocol != "vless" {
			return ErrInvalid
		}
		next = append(next, option.VLESSUser{Name: user.Key, UUID: string(user.Material), Flow: in.Flow})
	}
	return updatable.UpdateUsers(next)
}
