package subscription

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/strictjson"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/encoding/protowire"
)

const DefaultShadowsocksMethod = "2022-blake3-aes-128-gcm"

var shadowsocksMethods = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
	"aes-128-gcm":             16,
	"aes-256-gcm":             32,
	"chacha20-ietf-poly1305":  32,
}

var vmessSecurityModes = map[string]bool{
	"auto": true, "aes-128-gcm": true, "chacha20-poly1305": true, "none": true, "zero": true,
}

// EndpointTransport converts a validated link transport to its socket type.
func EndpointTransport(link string) string {
	if link == "udp" || link == "quic" {
		return "udp"
	}
	return "tcp"
}

// ClientOptions is the non-secret service configuration shared by provisioning,
// the snapshot compiler and subscription rendering. Never marshal this struct
// into an outbound. Each protocol selects the options needed by the client.
type ClientOptions struct {
	ServerName, WSPath, GRPCService, HTTPPath string
	Method, VMessSecurity, Obfs               string
	CongestionControl, UDPRelayMode           string
	TrafficPattern, Multiplexing              string
	RealityPublicKey, RealityShortID          string
	RealityMaxTimeDifference                  string
	AlterID, UpMbps, DownMbps                 uint32
	ECHPublicName                             string
	KernelTx, KernelRx                        bool
	MultiplexEnabled, MultiplexPadding        bool
	BrutalEnabled                             bool
	BrutalUpMbps, BrutalDownMbps              uint32
	ShadowTLSHandshakeServer                  string
	ZeroRTTHandshake, UDPOverStream           bool
	Masquerade                                policy.Masquerade
}

// fields is an exact allowlist. The same spelling cannot select different
// types at service creation and later during worker or client delivery.
func (o *ClientOptions) fields(protocol string) map[string]any {
	f := make(map[string]any)
	switch protocol {
	case "vless", "vmess", "trojan":
		f["ws_path"], f["grpc_service"], f["http_path"] = &o.WSPath, &o.GRPCService, &o.HTTPPath
		if protocol == "vmess" {
			f["security"], f["alter_id"] = &o.VMessSecurity, &o.AlterID
		} else {
			f["reality_public_key"], f["reality_short_id"] = &o.RealityPublicKey, &o.RealityShortID
			f["reality_max_time_difference"] = &o.RealityMaxTimeDifference
		}
	case "shadowsocks", "shadowtls":
		f["method"] = &o.Method
		if protocol == "shadowtls" {
			f["shadowtls_handshake_server"] = &o.ShadowTLSHandshakeServer
		}
	case "hysteria":
		f["up_mbps"], f["down_mbps"], f["obfs"] = &o.UpMbps, &o.DownMbps, &o.Obfs
	case "hysteria2":
		f["obfs"] = &o.Obfs
		f["masquerade_type"], f["masquerade_status"] = &o.Masquerade.Type, &o.Masquerade.Status
		f["masquerade_content_type"], f["masquerade_content"] = &o.Masquerade.ContentType, &o.Masquerade.Content
		f["masquerade_directory"], f["masquerade_url"] = &o.Masquerade.Directory, &o.Masquerade.URL
	case "tuic":
		f["congestion_control"], f["udp_relay_mode"] = &o.CongestionControl, &o.UDPRelayMode
		f["zero_rtt_handshake"], f["udp_over_stream"] = &o.ZeroRTTHandshake, &o.UDPOverStream
	case "naive":
		f["congestion_control"] = &o.CongestionControl
	case "anytls":
	case "mieru":
		f["traffic_pattern"], f["multiplexing"] = &o.TrafficPattern, &o.Multiplexing
	default:
		return nil
	}
	switch protocol {
	case "shadowsocks", "shadowtls", "mieru":
	default:
		f["server_name"], f["ech_public_name"] = &o.ServerName, &o.ECHPublicName
	}
	switch protocol {
	case "vless", "vmess", "trojan", "anytls":
		f["kernel_tx"], f["kernel_rx"] = &o.KernelTx, &o.KernelRx
	}
	switch protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "shadowtls":
		f["multiplex_enabled"], f["multiplex_padding"] = &o.MultiplexEnabled, &o.MultiplexPadding
		f["brutal_enabled"], f["brutal_up_mbps"], f["brutal_down_mbps"] = &o.BrutalEnabled, &o.BrutalUpMbps, &o.BrutalDownMbps
	}
	return f
}

func validOptionString(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\r\n\x00") && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validPath(value string) bool {
	return validOptionString(value, 256) && strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "?#\t\r\n\\")
}

// Validate the TrafficPattern envelope without linking the data plane into
// the API. Mirrors mieru/v3/apis/trafficpattern validation on the wire.
func validMieruTrafficPattern(encoded string) bool {
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) == 0 {
		return false
	}
	type tcpFragState struct {
		minLen, maxLen uint64
	}
	type nonceState struct {
		hasMin, hasMax bool
		minLen, maxLen uint64
	}
	var tcpFrag tcpFragState
	var nonce nonceState

	validTCPFragment := func(b []byte) bool {
		for len(b) > 0 {
			field, kind, n := protowire.ConsumeTag(b)
			if n < 0 || kind != protowire.VarintType {
				return false
			}
			b = b[n:]
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return false
			}
			b = b[n:]
			switch field {
			case 1: // enable
				if v > 1 {
					return false
				}
			case 2: // maxSleepMs [0, 100]
				if v > 100 {
					return false
				}
			case 3: // target [0, 1]
				if v > 1 {
					return false
				}
			case 4: // minLen [0, 1024]
				if v > 1024 {
					return false
				}
				tcpFrag.minLen = v
			case 5: // maxLen [0, 1024]
				if v > 1024 {
					return false
				}
				tcpFrag.maxLen = v
			case 6: // maxFragments: 0 or [2, 16]
				if v == 1 || v > 16 {
					return false
				}
			default:
				return false
			}
		}
		return true
	}

	validNonce := func(b []byte) bool {
		for len(b) > 0 {
			field, kind, n := protowire.ConsumeTag(b)
			if n < 0 {
				return false
			}
			b = b[n:]
			switch {
			case field >= 1 && field <= 4 && kind == protowire.VarintType:
				v, n := protowire.ConsumeVarint(b)
				if n < 0 {
					return false
				}
				b = b[n:]
				switch field {
				case 1: // type [0, 3]
					if v > 3 {
						return false
					}
				case 2: // applyToAllUDPPacket
					if v > 1 {
						return false
					}
				case 3: // minLen [0, 12]
					if v > 12 {
						return false
					}
					nonce.hasMin = true
					nonce.minLen = v
				case 4: // maxLen [0, 12]
					if v > 12 {
						return false
					}
					nonce.hasMax = true
					nonce.maxLen = v
				}
			case field == 5 && kind == protowire.BytesType: // customHexStrings
				s, n := protowire.ConsumeBytes(b)
				if n < 0 || !utf8.Valid(s) {
					return false
				}
				b = b[n:]
				decoded, err := hex.DecodeString(string(s))
				if err != nil || len(decoded) > 12 {
					return false
				}
			default:
				return false
			}
		}
		return true
	}

	validPadding := func(b []byte) bool {
		for len(b) > 0 {
			field, kind, n := protowire.ConsumeTag(b)
			if n < 0 || kind != protowire.VarintType || (field != 1 && field != 2) {
				return false
			}
			b = b[n:]
			v, n := protowire.ConsumeVarint(b)
			if n < 0 || v > 255 {
				return false
			}
			b = b[n:]
		}
		return true
	}

	validLowEntropy := func(b []byte) bool {
		for len(b) > 0 {
			field, kind, n := protowire.ConsumeTag(b)
			if n < 0 || kind != protowire.VarintType {
				return false
			}
			b = b[n:]
			v, n := protowire.ConsumeVarint(b)
			if n < 0 {
				return false
			}
			b = b[n:]
			switch field {
			case 1: // mode [0, 4]
				if v > 4 {
					return false
				}
			case 2: // maskRotation: 0..15 or 16*1..16*15 (16..240)
				if v > 15 && (v > 240 || v%16 != 0) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}

	for len(raw) > 0 {
		field, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return false
		}
		raw = raw[n:]
		switch {
		case (field == 1 || field == 2) && kind == protowire.VarintType: // seed, unlockAll
			v, n := protowire.ConsumeVarint(raw)
			if n < 0 {
				return false
			}
			if field == 1 && (int64(int32(v)) != int64(v) && uint64(int64(v)) != v || int64(v) < math.MinInt32 || int64(v) > math.MaxInt32) {
				// Accept signed 32-bit int32 varint (including negative sign-extended 64-bit)
				if int64(v) < math.MinInt32 || int64(v) > math.MaxInt32 {
					return false
				}
			}
			if field == 2 && v > 1 {
				return false
			}
			raw = raw[n:]
		case field >= 3 && field <= 6 && kind == protowire.BytesType: // nested patterns
			nested, n := protowire.ConsumeBytes(raw)
			if n < 0 {
				return false
			}
			raw = raw[n:]
			var ok bool
			switch field {
			case 3:
				ok = validTCPFragment(nested)
			case 4:
				ok = validNonce(nested)
			case 5:
				ok = validPadding(nested)
			case 6:
				ok = validLowEntropy(nested)
			}
			if !ok {
				return false
			}
		default:
			return false
		}
	}
	if tcpFrag.minLen > 0 && tcpFrag.maxLen > 0 && tcpFrag.minLen > tcpFrag.maxLen {
		return false
	}
	if nonce.hasMin && nonce.hasMax && nonce.minLen > nonce.maxLen {
		return false
	}
	return true
}

func validHex(value string, limit int) bool {
	if len(value) > limit || len(value)%2 != 0 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validServiceName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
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

func parseClientOptions(protocol string, raw []byte) (ClientOptions, error) {
	var o ClientOptions
	f := o.fields(protocol)
	if f == nil {
		return o, ErrInvalid
	}
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	var fields map[string]json.RawMessage
	if strictjson.Decode(raw, &fields) != nil || fields == nil {
		return o, ErrInvalid
	}
	for key, value := range fields {
		ptr, ok := f[key]
		if !ok || json.Unmarshal(value, ptr) != nil {
			return o, ErrInvalid
		}
		switch field := ptr.(type) {
		case *string:
			// The HTML body may have whitespace and newlines. Masquerade.Valid
			// applies its separate size and control character limits.
			if key == "masquerade_content" {
				continue
			}
			limit := 256
			if key == "masquerade_url" {
				limit = 1024
			}
			if !validOptionString(*field, limit) {
				return o, ErrInvalid
			}
		case *uint32:
			if *field == 0 && key != "alter_id" {
				return o, ErrInvalid
			}
		}
	}
	if o.ServerName != "" && !validPublicHost(o.ServerName) ||
		o.WSPath != "" && !validPath(o.WSPath) ||
		o.HTTPPath != "" && !validPath(o.HTTPPath) ||
		o.GRPCService != "" && !validServiceName(o.GRPCService) ||
		o.RealityShortID != "" && !validHex(o.RealityShortID, 16) ||
		o.ECHPublicName != "" && !netpolicy.DNSName(strings.ToLower(o.ECHPublicName)) {
		return o, ErrInvalid
	}
	if o.RealityPublicKey != "" {
		key, err := base64.RawURLEncoding.Strict().DecodeString(o.RealityPublicKey)
		if err != nil || len(key) != 32 {
			return o, ErrInvalid
		}
	}
	if o.RealityMaxTimeDifference != "" {
		delta, err := time.ParseDuration(o.RealityMaxTimeDifference)
		if err != nil || delta < time.Second || delta > 5*time.Minute {
			return o, ErrInvalid
		}
	}
	if o.VMessSecurity != "" && !vmessSecurityModes[o.VMessSecurity] || o.AlterID > 65535 ||
		o.Method != "" && shadowsocksMethods[o.Method] == 0 ||
		o.UpMbps > 1_000_000 || o.DownMbps > 1_000_000 ||
		o.UDPRelayMode != "" && (o.UDPOverStream || o.UDPRelayMode != "native" && o.UDPRelayMode != "quic") {
		return o, ErrInvalid
	}
	if o.MultiplexEnabled && (o.KernelTx || o.KernelRx) ||
		!o.MultiplexEnabled && (o.MultiplexPadding || o.BrutalEnabled) ||
		o.BrutalEnabled && (o.BrutalUpMbps == 0 || o.BrutalUpMbps > 1_000_000 || o.BrutalDownMbps == 0 || o.BrutalDownMbps > 1_000_000) ||
		!o.BrutalEnabled && (o.BrutalUpMbps != 0 || o.BrutalDownMbps != 0) {
		return o, ErrInvalid
	}
	switch protocol {
	case "mieru":
		if o.TrafficPattern != "" && !validMieruTrafficPattern(o.TrafficPattern) {
			return o, ErrInvalid
		}
		switch o.Multiplexing {
		case "", "MULTIPLEXING_DEFAULT", "MULTIPLEXING_OFF", "MULTIPLEXING_LOW", "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH":
		default:
			return o, ErrInvalid
		}
	case "shadowtls":
		if !netpolicy.DNSName(strings.ToLower(o.ShadowTLSHandshakeServer)) {
			return o, ErrInvalid
		}
	case "naive":
		switch o.CongestionControl {
		case "", "cubic", "reno", "bbr", "bbr2":
		default:
			return o, ErrInvalid
		}
	case "tuic":
		switch o.CongestionControl {
		case "", "cubic", "new_reno", "bbr":
		default:
			return o, ErrInvalid
		}
	case "hysteria":
		if o.UpMbps == 0 || o.DownMbps == 0 || o.Obfs != "" && (len(o.Obfs) > 64 || !validServiceName(o.Obfs)) {
			return o, ErrInvalid
		}
	case "hysteria2":
		if o.Obfs != "" && o.Obfs != "salamander" || !o.Masquerade.Valid() {
			return o, ErrInvalid
		}
	}
	return o, nil
}

// ValidateClientOptions checks protocol-specific field names, types and bounds.
// Use ParseServiceOptions when the transport and security profile are known.
func ValidateClientOptions(protocol string, raw []byte) error {
	_, err := parseClientOptions(protocol, raw)
	return err
}

// ParseServiceOptions validates a complete profile before issuing secrets.
// Reality keys may be absent during creation, before a service ID exists.
func ParseServiceOptions(p policy.Profile, raw []byte) (ClientOptions, error) {
	handler, ok := policy.HandlerFor(p)
	if !ok || handler != policy.SingBox {
		return ClientOptions{}, ErrInvalid
	}
	o, err := parseClientOptions(p.Protocol, raw)
	if err != nil {
		return ClientOptions{}, err
	}
	if (o.WSPath != "") != (p.Transport == "ws") ||
		(o.GRPCService != "") != (p.Transport == "grpc") ||
		(o.HTTPPath != "") != (p.Transport == "http" || p.Transport == "httpupgrade") ||
		p.Transport != "quic" && o.CongestionControl != "" ||
		p.Security == "none" && o.ServerName != "" ||
		p.Security == "reality" && !netpolicy.DNSName(strings.ToLower(o.ServerName)) ||
		p.Security != "reality" && (o.RealityPublicKey != "" || o.RealityShortID != "" || o.RealityMaxTimeDifference != "") ||
		o.ECHPublicName != "" && (p.Security != "tls" || o.ServerName != "" && !netpolicy.DNSName(strings.ToLower(o.ServerName))) ||
		(o.KernelTx || o.KernelRx) && !policy.ValidKernelTLS(p) ||
		o.MultiplexEnabled && !policy.ValidMultiplex(p) ||
		o.BrutalEnabled && !policy.ValidBrutal(p) {
		return ClientOptions{}, ErrInvalid
	}
	return o, nil
}

// ValidForHost rejects ambiguous ECH identities when the service falls back to
// an endpoint IP. A distinct DNS server_name permits an IP endpoint.
func (o ClientOptions) ValidForHost(host string) bool {
	return o.ECHPublicName == "" || o.ServerName != "" || netpolicy.DNSName(strings.ToLower(host))
}

// Requires114 identifies features older workers could silently ignore.
func (o ClientOptions) Requires114(p policy.Profile) bool {
	return p.Protocol == "shadowtls" || p.Protocol == "naive" && p.Transport == "quic" ||
		p.Security == "reality" && (p.Protocol != "vless" || p.Transport != "tcp" || p.Flow != "" || o.RealityMaxTimeDifference != "") ||
		o.ECHPublicName != "" || o.KernelTx || o.KernelRx || o.MultiplexEnabled || o.ZeroRTTHandshake || o.UDPOverStream ||
		p.Protocol == "hysteria2" && (o.Obfs != "" || o.Masquerade != (policy.Masquerade{}))
}
