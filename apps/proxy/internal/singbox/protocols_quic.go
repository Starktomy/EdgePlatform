package singbox

import (
	"bytes"
	"encoding/base64"
	"errors"
	"sort"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/policy"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/tuic"
)

// ErrHysteriaRebuildRequired marks the hysteria v1 inbound, whose upstream
// fork does not expose a hot user-update interface. Callers must rebuild the
// runtime while retaining the previous instance when construction fails.
var ErrHysteriaRebuildRequired = errors.New("sing-box hysteria listener requires rebuild for user changes")

type hysteriaHandler struct{}
type hysteria2Handler struct{}
type tuicHandler struct{}

func init() {
	protocolHandlers["hysteria"] = hysteriaHandler{}
	protocolHandlers["hysteria2"] = hysteria2Handler{}
	protocolHandlers["tuic"] = tuicHandler{}
}

func quicInbound(in *artifact.Inbound, protocol string) bool {
	return in != nil && in.Protocol == protocol && in.LinkTransport == "quic" &&
		in.SecurityMode == "tls" && in.FlowKey == "" && in.RequireDisconnect &&
		in.RequireAccounting && in.Udp && len(in.SealedCertificateRef) == 32 &&
		in.Listener != nil && in.Listener.Transport == artifact.Listener_UDP
}

func quicTransportFieldsEmpty(options InboundOptions) bool {
	return options.Method == "" && options.ServerPassword == "" && options.AlterID == 0 &&
		options.WSPath == "" && options.GRPCService == "" && options.HTTPPath == "" &&
		len(options.HTTPHost) == 0 && options.RealityPrivateKey == "" &&
		len(options.RealityShortID) == 0 && options.RealityHandshake == "" &&
		options.RealityHandshakePort == 0 && options.RealityServerName == "" &&
		options.RealityMaxTimeDifference == "" && options.PaddingScheme == "" &&
		options.MieruTransport == "" && options.TrafficPattern == "" &&
		options.ShadowTLSHandshakeServer == "" &&
		!options.MultiplexEnabled && !options.MultiplexPadding &&
		!options.BrutalEnabled && options.BrutalUpMbps == 0 && options.BrutalDownMbps == 0
}

func validQuicToken(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validBase64URL32(raw []byte) bool {
	if len(raw) != 43 {
		return false
	}
	for _, c := range raw {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') && c != '-' && c != '_' {
			return false
		}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(string(raw))
	return err == nil && len(decoded) == 32
}

func validQuicPassword(value string) bool {
	return len(value) > 0 && len(value) <= 256 && validQuicToken(value)
}

func validateQuicCommon(in *artifact.Inbound, protocol string) (Inbound, InboundOptions, error) {
	if !quicInbound(in, protocol) {
		return Inbound{}, InboundOptions{}, ErrInvalid
	}
	entry, err := inboundFromProto(in)
	if err != nil {
		return Inbound{}, InboundOptions{}, ErrInvalid
	}
	if err := validateTLSConfig(entry); err != nil || !quicTransportFieldsEmpty(entry.Options) {
		return Inbound{}, InboundOptions{}, ErrInvalid
	}
	return entry, entry.Options, nil
}

func sortedQUICUsers(users []User, protocol string) ([]User, error) {
	out := append([]User(nil), users...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	for _, user := range out {
		if user.Protocol != protocol || user.Key == "" {
			return nil, ErrInvalid
		}
	}
	return out, nil
}

func (hysteriaHandler) Name() string { return "hysteria" }

func (hysteriaHandler) RegisterInbound(registry *inbound.Registry) {
	hysteria.RegisterInbound(registry)
}

func (hysteriaHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_UDP
}

func (hysteriaHandler) UpdatesSupported() bool { return false }

func (hysteriaHandler) ValidateInbound(in *artifact.Inbound) error {
	_, options, err := validateQuicCommon(in, "hysteria")
	if err != nil || options.UpMbps == 0 || options.DownMbps == 0 ||
		options.UpMbps > 1_000_000 || options.DownMbps > 1_000_000 ||
		options.ObfsPassword != "" || options.CongestionControl != "" ||
		options.MasqueradeStatus != 0 || options.MasqueradeContentType != "" ||
		options.MasqueradeContent != "" || options.ZeroRTTHandshake {
		return ErrInvalid
	}
	if options.Obfs != "" && !validQuicToken(options.Obfs) {
		return ErrInvalid
	}
	return nil
}

func (hysteriaHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	if !validBase64URL32(raw) {
		return nil, ErrInvalid
	}
	return append([]byte(nil), raw...), nil
}

func (hysteriaHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted, err := sortedQUICUsers(users, "hysteria")
	if err != nil {
		return nil, err
	}
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		rawUsers = append(rawUsers, map[string]any{"name": user.Key, "auth_str": string(user.Material)})
	}
	base := map[string]any{
		"type": "hysteria", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"up_mbps": in.Options.UpMbps, "down_mbps": in.Options.DownMbps,
		"users": rawUsers,
	}
	if in.Options.Obfs != "" {
		base["obfs"] = in.Options.Obfs
	}
	if err := applyTLS(base, in, []string{"h3"}); err != nil {
		return nil, err
	}
	return base, nil
}

func (hysteriaHandler) UpdateUsers(adapter.InboundManager, Inbound, []User) error {
	return ErrHysteriaRebuildRequired
}

func (hysteria2Handler) Name() string { return "hysteria2" }

func (hysteria2Handler) RegisterInbound(registry *inbound.Registry) {
	inbound.Register(registry, "hysteria2", newHysteria2Inbound)
}

func (hysteria2Handler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_UDP
}

func (hysteria2Handler) UpdatesSupported() bool { return false }

func (hysteria2Handler) ValidateInbound(in *artifact.Inbound) error {
	_, options, err := validateQuicCommon(in, "hysteria2")
	if err != nil || options.CongestionControl != "" || options.UpMbps > 1_000_000 || options.DownMbps > 1_000_000 || options.ZeroRTTHandshake {
		return ErrInvalid
	}
	if options.Obfs == "" {
		if options.ObfsPassword != "" {
			return ErrInvalid
		}
	} else if options.Obfs != "salamander" || !validQuicPassword(options.ObfsPassword) {
		return ErrInvalid
	}
	return nil
}

func (hysteria2Handler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	if !validBase64URL32(raw) {
		return nil, ErrInvalid
	}
	return append([]byte(nil), raw...), nil
}

func (hysteria2Handler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted, err := sortedQUICUsers(users, "hysteria2")
	if err != nil {
		return nil, err
	}
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		rawUsers = append(rawUsers, map[string]any{"name": user.Key, "password": string(user.Material)})
	}
	base := map[string]any{
		"type": "hysteria2", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"users": rawUsers,
	}
	if in.Options.UpMbps != 0 {
		base["up_mbps"] = in.Options.UpMbps
	}
	if in.Options.DownMbps != 0 {
		base["down_mbps"] = in.Options.DownMbps
	}
	if in.Options.Obfs != "" {
		base["obfs"] = map[string]any{"type": "salamander", "password": in.Options.ObfsPassword}
	}
	m := in.Options.masquerade()
	if !m.Valid() {
		return nil, ErrInvalid
	}
	switch {
	case m.Type == "file":
		base["masquerade"] = map[string]any{"type": m.Type, "directory": m.Directory}
	case m.Type == "proxy":
		base["masquerade"] = map[string]any{"type": m.Type, "url": m.URL, "rewrite_host": true}
	case m != (policy.Masquerade{}):
		status := in.Options.MasqueradeStatus
		if status == 0 {
			status = 200
		}
		ct := in.Options.MasqueradeContentType
		if ct == "" {
			ct = "text/html; charset=utf-8"
		}
		base["masquerade"] = map[string]any{
			"type":        "string",
			"status_code": status,
			"headers":     map[string][]string{"Content-Type": {ct}},
			"content":     in.Options.MasqueradeContent,
		}
	}
	if err := applyTLS(base, in, []string{"h3"}); err != nil {
		return nil, err
	}
	return base, nil
}

func (hysteria2Handler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.Hysteria2User])
	if !ok {
		return ErrInvalid
	}
	sorted, err := sortedQUICUsers(users, "hysteria2")
	if err != nil {
		return err
	}
	next := make([]option.Hysteria2User, 0, len(sorted))
	for _, user := range sorted {
		next = append(next, option.Hysteria2User{Name: user.Key, Password: string(user.Material)})
	}
	return updatable.UpdateUsers(next)
}

func (tuicHandler) Name() string { return "tuic" }

func (tuicHandler) RegisterInbound(registry *inbound.Registry) {
	tuic.RegisterInbound(registry)
}

func (tuicHandler) ListenerTransport() artifact.Listener_Transport {
	return artifact.Listener_UDP
}

func (tuicHandler) UpdatesSupported() bool { return false }

func (tuicHandler) ValidateInbound(in *artifact.Inbound) error {
	_, options, err := validateQuicCommon(in, "tuic")
	if err != nil || options.Obfs != "" || options.ObfsPassword != "" ||
		options.UpMbps != 0 || options.DownMbps != 0 ||
		options.MasqueradeStatus != 0 || options.MasqueradeContentType != "" || options.MasqueradeContent != "" {
		return ErrInvalid
	}
	switch options.CongestionControl {
	case "", "cubic", "new_reno", "bbr":
	default:
		return ErrInvalid
	}
	return nil
}

func (tuicHandler) ValidateMaterial(_ Inbound, raw []byte) ([]byte, error) {
	parts := bytes.SplitN(raw, []byte{'\n'}, 2)
	if len(parts) != 2 {
		return nil, ErrInvalid
	}
	uuid, ok := canonicalUUID(parts[0])
	if !ok || !validBase64URL32(parts[1]) {
		return nil, ErrInvalid
	}
	return []byte(strings.ToLower(uuid) + "\n" + string(parts[1])), nil
}

func (tuicHandler) BuildInbound(in Inbound, users []User) (map[string]any, error) {
	sorted, err := sortedQUICUsers(users, "tuic")
	if err != nil {
		return nil, err
	}
	rawUsers := make([]map[string]any, 0, len(sorted))
	for _, user := range sorted {
		parts := bytes.SplitN(user.Material, []byte{'\n'}, 2)
		if len(parts) != 2 {
			return nil, ErrInvalid
		}
		rawUsers = append(rawUsers, map[string]any{"name": user.Key,
			"uuid": string(parts[0]), "password": string(parts[1])})
	}
	base := map[string]any{
		"type": "tuic", "tag": in.Tag, "listen": "127.0.0.1", "listen_port": in.Port,
		"users": rawUsers,
	}
	if in.Options.CongestionControl != "" {
		base["congestion_control"] = in.Options.CongestionControl
	}
	if in.Options.ZeroRTTHandshake {
		base["zero_rtt_handshake"] = true
	}
	if err := applyTLS(base, in, []string{"h3"}); err != nil {
		return nil, err
	}
	return base, nil
}

func (tuicHandler) UpdateUsers(manager adapter.InboundManager, in Inbound, users []User) error {
	if manager == nil {
		return ErrInvalid
	}
	existing, ok := manager.Get(in.Tag)
	if !ok {
		return ErrInvalid
	}
	updatable, ok := existing.(adapter.UpdatableInbound[option.TUICUser])
	if !ok {
		return ErrInvalid
	}
	sorted, err := sortedQUICUsers(users, "tuic")
	if err != nil {
		return err
	}
	next := make([]option.TUICUser, 0, len(sorted))
	for _, user := range sorted {
		parts := bytes.SplitN(user.Material, []byte{'\n'}, 2)
		if len(parts) != 2 {
			return ErrInvalid
		}
		next = append(next, option.TUICUser{Name: user.Key, UUID: string(parts[0]), Password: string(parts[1])})
	}
	return updatable.UpdateUsers(next)
}
