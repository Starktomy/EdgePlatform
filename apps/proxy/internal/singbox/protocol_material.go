package singbox

import (
	"encoding/base64"
	"sort"
	"strings"
)

func canonicalLowerUUID(raw []byte) ([]byte, bool) {
	uuid, ok := canonicalUUID(raw)
	if !ok || uuid != string(raw) {
		return nil, false
	}
	return []byte(uuid), true
}

func canonicalPassword(raw []byte) ([]byte, bool) {
	if len(raw) != 43 {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(string(raw))
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != string(raw) {
		return nil, false
	}
	return append([]byte(nil), raw...), true
}

func validProtocolUsername(value string) bool {
	if len(value) < 1 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
			c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func splitUserPassword(raw []byte) (string, string, bool) {
	parts := strings.Split(string(raw), "\n")
	if len(parts) != 2 || !validProtocolUsername(parts[0]) {
		return "", "", false
	}
	if _, ok := canonicalPassword([]byte(parts[1])); !ok {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func onlyTransportTLS(in Inbound, allowAlterID, allowPadding bool) bool {
	o := in.Options
	return (allowAlterID || o.AlterID == 0) && o.Method == "" && o.ServerPassword == "" &&
		o.Obfs == "" && o.ObfsPassword == "" &&
		o.UpMbps == 0 && o.DownMbps == 0 && o.CongestionControl == "" && (allowPadding || o.PaddingScheme == "") &&
		o.MieruTransport == "" && o.TrafficPattern == "" &&
		o.MasqueradeStatus == 0 && o.MasqueradeContentType == "" && o.MasqueradeContent == "" &&
		o.ShadowTLSHandshakeServer == "" && !o.ZeroRTTHandshake
}

func sortedUsers(users []User) []User {
	out := append([]User(nil), users...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

type protocolLoginHandler interface {
	Login(Inbound, []byte) string
}

func protocolLogin(handler ProtocolHandler, in Inbound, user User) string {
	if h, ok := handler.(protocolLoginHandler); ok {
		if login := h.Login(in, user.Material); login != "" {
			return login
		}
	}
	return user.Key
}

func userAliases(cfg *Config) map[aliasKey]string {
	aliases := make(map[aliasKey]string, len(cfg.Users))
	for _, in := range cfg.Inbounds {
		handler, known := ProtocolHandlerFor(in.Protocol)
		if !known {
			continue
		}
		ep := strings.TrimPrefix(in.Tag, "singbox-")
		for _, user := range cfg.Users {
			if user.Protocol != in.Protocol {
				continue
			}
			if _, ok := user.Endpoints[ep]; !ok && len(user.Endpoints) > 0 {
				continue
			}
			aliases[aliasKey{inbound: in.Tag, user: protocolLogin(handler, in, user)}] = user.Key
		}
	}
	return aliases
}
