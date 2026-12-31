package subscription

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestServiceProfilesAndSchemaSelection(t *testing.T) {
	for _, tc := range []struct {
		protocol, link, security, flow, options string
		extensions                              bool
	}{
		{"naive", "tcp", "tls", "", "{}", false},
		{"tuic", "quic", "tls", "", `{"udp_relay_mode":"quic"}`, false},
		{"vless", "tcp", "reality", "", `{"server_name":"example.org"}`, false},
		{"vless", "tcp", "tls", "xtls-rprx-vision", "{}", false},
		{"vmess", "tcp", "tls", "", `{"kernel_tx":false}`, false},
		{"vless", "tcp", "reality", "xtls-rprx-vision", `{"server_name":"example.org"}`, true},
		{"vless", "http", "reality", "", `{"http_path":"/path","server_name":"example.org"}`, true},
		{"trojan", "grpc", "reality", "", `{"grpc_service":"grpc","server_name":"example.org","reality_max_time_difference":"5m"}`, true},
		{"vmess", "tcp", "tls", "", `{"kernel_rx":true}`, true},
		{"trojan", "tcp", "tls", "", `{"kernel_tx":true}`, true},
		{"anytls", "tcp", "tls", "", `{"ech_public_name":"cover.example.org"}`, true},
		{"vless", "ws", "tls", "", `{"ws_path":"/","multiplex_enabled":true}`, true},
		{"shadowtls", "tcp", "native", "", `{"shadowtls_handshake_server":"example.org"}`, true},
		{"hysteria2", "quic", "tls", "", `{"obfs":"salamander"}`, true},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"string","masquerade_content":"hello\nworld"}`, true},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"file","masquerade_directory":"website_1"}`, true},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"proxy","masquerade_url":"https://example.org/site/"}`, true},
		{"tuic", "quic", "tls", "", `{"zero_rtt_handshake":true}`, true},
		{"tuic", "quic", "tls", "", `{"udp_over_stream":true}`, true},
		{"naive", "quic", "tls", "", "{}", true},
	} {
		p := policy.Profile{Protocol: tc.protocol, Transport: tc.link, Security: tc.security, Flow: tc.flow}
		o, err := ParseServiceOptions(p, []byte(tc.options))
		if err != nil || o.Requires114(p) != tc.extensions {
			t.Errorf("profile %+v options %s: expected 1.14=%v, got %v, err=%v", p, tc.options, tc.extensions, o.Requires114(p), err)
		}
	}
}

func TestMieruClientOptions(t *testing.T) {
	encodePattern := func(fields ...func([]byte) []byte) string {
		var b []byte
		for _, fn := range fields {
			b = fn(b)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	submsg := func(field protowire.Number, inner func([]byte) []byte) func([]byte) []byte {
		return func(b []byte) []byte {
			b = protowire.AppendTag(b, field, protowire.BytesType)
			return protowire.AppendBytes(b, inner(nil))
		}
	}
	varintField := func(field protowire.Number, v uint64) func([]byte) []byte {
		return func(b []byte) []byte {
			b = protowire.AppendTag(b, field, protowire.VarintType)
			return protowire.AppendVarint(b, v)
		}
	}
	bytesField := func(field protowire.Number, s string) func([]byte) []byte {
		return func(b []byte) []byte {
			b = protowire.AppendTag(b, field, protowire.BytesType)
			return protowire.AppendBytes(b, []byte(s))
		}
	}

	for _, level := range []string{"DEFAULT", "OFF", "LOW", "MIDDLE", "HIGH"} {
		raw := `{"traffic_pattern":"CAE=","multiplexing":"MULTIPLEXING_` + level + `"}`
		if err := ValidateClientOptions("mieru", []byte(raw)); err != nil {
			t.Errorf("valid Mieru level %s: %v", level, err)
		}
	}
	validCustomHex := encodePattern(submsg(4, func(b []byte) []byte {
		b = varintField(1, 3)(b)
		return bytesField(5, "00010203")(b)
	}))
	validLowEntropy := encodePattern(submsg(6, func(b []byte) []byte {
		b = varintField(1, 2)(b)
		return varintField(2, 32)(b)
	}))
	for _, raw := range []string{
		`{}`,
		`{"traffic_pattern":"GgIQZA=="}`,
		`{"traffic_pattern":"` + validCustomHex + `"}`,
		`{"traffic_pattern":"` + validLowEntropy + `"}`,
	} {
		if err := ValidateClientOptions("mieru", []byte(raw)); err != nil {
			t.Errorf("valid Mieru options %s: %v", raw, err)
		}
	}
	invalidPatterns := []string{
		"LOW_ENTROPY",
		"CAF=",     // noncanonical Base64
		"CA==",     // truncated seed
		"GgEQ",     // truncated nested field
		"GAA=",     // wrong wire type for tcpFragment
		"GgIQZQ==", // tcpFragment.maxSleepMs = 101
		encodePattern(submsg(3, varintField(3, 2))), // tcpFragment.target = 2
		encodePattern(submsg(3, func(b []byte) []byte {
			b = varintField(4, 200)(b)
			return varintField(5, 100)(b)
		})), // tcpFragment.minLen > maxLen
		encodePattern(submsg(3, varintField(6, 1))), // tcpFragment.maxFragments = 1
		encodePattern(submsg(4, func(b []byte) []byte {
			b = varintField(3, 8)(b)
			return varintField(4, 4)(b)
		})), // nonce.minLen > maxLen
		encodePattern(submsg(4, varintField(4, 13))),                     // nonce.maxLen = 13
		encodePattern(submsg(4, bytesField(5, "zz"))),                    // nonce.customHexStrings invalid hex
		encodePattern(submsg(4, bytesField(5, strings.Repeat("aa", 13)))), // nonce.customHexStrings > 12 bytes
		encodePattern(submsg(5, varintField(2, 256))),                    // padding.maxEndPaddingLen = 256
		encodePattern(submsg(6, varintField(1, 5))),                      // lowEntropy.mode = 5
		encodePattern(submsg(6, varintField(2, 17))),                     // lowEntropy.maskRotation = 17
	}
	for _, pat := range invalidPatterns {
		raw := `{"traffic_pattern":"` + pat + `"}`
		if !errors.Is(ValidateClientOptions("mieru", []byte(raw)), ErrInvalid) {
			t.Errorf("accepted invalid Mieru pattern %s", pat)
		}
	}
	for _, raw := range []string{
		`{"multiplexing":"low"}`,
		`{"multiplexing":"MULTIPLEXING_MEDIUM"}`,
	} {
		if !errors.Is(ValidateClientOptions("mieru", []byte(raw)), ErrInvalid) {
			t.Errorf("accepted invalid Mieru options %s", raw)
		}
	}
}

func TestServiceOptionsRejectIncompatibleAndSecretSettings(t *testing.T) {
	for _, tc := range []struct {
		protocol, link, security, flow, options string
	}{
		{"naive", "tcp", "tls", "", `{"congestion_control":"reno"}`},
		{"naive", "quic", "tls", "", `{"congestion_control":"new_reno"}`},
		{"tuic", "quic", "tls", "", `{"congestion_control":"bbr2"}`},
		{"tuic", "quic", "tls", "", `{"udp_over_stream":true,"udp_relay_mode":"native"}`},
		{"tuic", "quic", "tls", "", `{"zero_rtt_handshake":1}`},
		{"tuic", "quic", "tls", "", `{"kernel_tx":true}`},
		{"vless", "tcp", "tls", "", `{"ech_key":"private"}`},
		{"vless", "tcp", "tls", "", `{"ech_public_name":"127.0.0.1"}`},
		{"vless", "tcp", "tls", "", `{"ech_public_name":"cover.example.org","server_name":"127.0.0.1"}`},
		{"vless", "tcp", "tls", "", `{"kernel_tx":null}`},
		{"vless", "tcp", "tls", "", `{"kernel_tx":true,"kernel_tx":false}`},
		{"vless", "tcp", "tls", "", `{"kernel_tx":true,"multiplex_enabled":true}`},
		{"vless", "ws", "tls", "", `{"ws_path":"/","kernel_rx":true}`},
		{"vless", "tcp", "tls", "xtls-rprx-vision", `{"kernel_tx":true}`},
		{"vless", "tcp", "tls", "xtls-rprx-vision", `{"multiplex_enabled":true}`},
		{"vless", "tcp", "tls", "", `{"multiplex_padding":true}`},
		{"vless", "tcp", "tls", "", `{"brutal_enabled":true,"brutal_up_mbps":1,"brutal_down_mbps":1}`},
		{"vless", "tcp", "tls", "", `{"multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":1}`},
		{"vless", "tcp", "tls", "", `{"multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":1,"brutal_down_mbps":1000001}`},
		{"vless", "ws", "tls", "", `{"ws_path":"/","multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":10,"brutal_down_mbps":10}`},
		{"vless", "grpc", "tls", "", `{"grpc_service":"tun","multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":10,"brutal_down_mbps":10}`},
		{"vless", "http", "tls", "", `{"http_path":"/","multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":10,"brutal_down_mbps":10}`},
		{"vless", "httpupgrade", "tls", "", `{"http_path":"/","multiplex_enabled":true,"brutal_enabled":true,"brutal_up_mbps":10,"brutal_down_mbps":10}`},
		{"trojan", "tcp", "none", "", `{}`},
		{"vless", "tcp", "reality", "", `{"server_name":"example.org","reality_private_key":"secret"}`},
		{"vless", "tcp", "reality", "", `{"server_name":"example.org","reality_max_time_difference":"301s"}`},
		{"vless", "tcp", "reality", "", `{"server_name":"example.org","ech_public_name":"cover.example.org"}`},
		{"trojan", "ws", "reality", "", `{"server_name":"example.org","ws_path":"/"}`},
		{"trojan", "tcp", "tls", "", `{"reality_max_time_difference":"15s"}`},
		{"shadowsocks", "udp", "native", "", `{"multiplex_enabled":true}`},
		{"shadowtls", "tcp", "native", "", "{}"},
		{"shadowtls", "tcp", "native", "", `{"shadowtls_handshake_server":"node.internal"}`},
		{"shadowtls", "tcp", "native", "", `{"shadowtls_handshake_server":"example.org","password":"secret"}`},
		{"hysteria2", "quic", "tls", "", `{"obfs":"salamander","obfs_password":"secret"}`},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"file","masquerade_directory":"../secret"}`},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"proxy","masquerade_url":"https://127.0.0.1/"}`},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"proxy","masquerade_url":"https://example.org","masquerade_content":"mixed"}`},
		{"hysteria2", "quic", "tls", "", `{"masquerade_type":"string","masquerade_content_type":"text/html\r\nX:true","masquerade_status":200}`},
	} {
		p := policy.Profile{Protocol: tc.protocol, Transport: tc.link, Security: tc.security, Flow: tc.flow}
		if _, err := ParseServiceOptions(p, []byte(tc.options)); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted invalid profile %+v options %s", p, tc.options)
		}
	}
}

func TestECHRequiresAnInnerDNSName(t *testing.T) {
	p := policy.Profile{Protocol: "vless", Transport: "tcp", Security: "tls"}
	o, err := ParseServiceOptions(p, []byte(`{"ech_public_name":"public.example.org"}`))
	if err != nil || o.ValidForHost("192.0.2.2") || !o.ValidForHost("private.example.org") {
		t.Fatal("invalid ECH endpoint validation")
	}
	o.ServerName = "private.example.org"
	if !o.ValidForHost("192.0.2.2") {
		t.Fatal("IP with explicit ECH inner SNI rejected")
	}
}

func TestShadowTLSRoutingAndCredentialPair(t *testing.T) {
	s := &Service{secret: bytes.Repeat([]byte{0x23}, 32)}
	principal := testID(t)
	var endpoints []readyEndpoint
	for _, name := range []string{"mixed-in", "shadowtls-mixed-in", strings.Repeat("x", 48) + "a", strings.Repeat("x", 48) + "b"} {
		endpoints = append(endpoints, readyEndpoint{
			Port: 443, Host: "node.example.org", ServiceName: name, ServiceID: testID(t),
			Transport: "tcp", LinkTransport: "tcp", Protocol: "shadowtls", SecurityMode: "native",
			ClientOptions: sql.NullString{Valid: true, String: `{"shadowtls_handshake_server":"target.example.org","multiplex_enabled":true}`},
		})
	}
	raw, err := s.renderConfig(principal, 3, endpoints)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Route     struct{ Final string }
		Outbounds []map[string]any
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Outbounds) != 2*len(endpoints) ||
		cfg.Route.Final != cfg.Outbounds[0]["tag"] {
		t.Fatal("invalid route for stacked ShadowTLS endpoints")
	}
	pass, _ := proxyidentity.Password(s.secret, "shadowtls", principal, principal, 3, 32)
	ss, _ := proxyidentity.ShadowsocksPassword(s.secret, principal, principal, 3, DefaultShadowsocksMethod)
	used := map[string]bool{"mixed-in": true}
	for i, e := range endpoints {
		inner, outer := cfg.Outbounds[2*i], cfg.Outbounds[2*i+1]
		server, _ := proxyidentity.ShadowsocksServerPassword(s.secret, e.ServiceID, DefaultShadowsocksMethod)
		if inner["type"] != "shadowsocks" || inner["network"] != "tcp" || inner["password"] != server+":"+ss ||
			inner["multiplex"] == nil || inner["detour"] != outer["tag"] ||
			outer["type"] != "shadowtls" || outer["version"] != float64(3) || outer["password"] != pass ||
			outer["multiplex"] != nil || outer["tls"].(map[string]any)["server_name"] != "target.example.org" {
			t.Fatal("incorrect ShadowTLS v3 chain")
		}
		for _, tag := range []string{inner["tag"].(string), outer["tag"].(string)} {
			if used[tag] {
				t.Fatalf("duplicate tag %q", tag)
			}
			used[tag] = true
		}
	}
}

func TestRenderHysteriaALPNAndShadowsocksNetwork(t *testing.T) {
	s := &Service{secret: bytes.Repeat([]byte{0x23}, 32)}
	principal := testID(t)
	endpoints := []readyEndpoint{
		{
			ID: testID(t), Host: "hy.example.org", Port: 443, Transport: "udp",
			ServiceID: testID(t), ServiceName: "a-hysteria", Protocol: "hysteria",
			LinkTransport: "quic", SecurityMode: "tls",
			ClientOptions: sql.NullString{Valid: true, String: `{"up_mbps":20,"down_mbps":50}`},
		},
		{
			ID: testID(t), Host: "ss-tcp.example.org", Port: 8388, Transport: "tcp",
			ServiceID: testID(t), ServiceName: "b-ss-tcp", Protocol: "shadowsocks",
			LinkTransport: "tcp", SecurityMode: "native",
			ClientOptions: sql.NullString{Valid: true, String: `{"method":"2022-blake3-aes-128-gcm"}`},
		},
		{
			ID: testID(t), Host: "ss-mux.example.org", Port: 8389, Transport: "tcp",
			ServiceID: testID(t), ServiceName: "c-ss-mux", Protocol: "shadowsocks",
			LinkTransport: "tcp", SecurityMode: "native",
			ClientOptions: sql.NullString{Valid: true, String: `{"method":"2022-blake3-aes-128-gcm","multiplex_enabled":true}`},
		},
		{
			ID: testID(t), Host: "ss-udp.example.org", Port: 8390, Transport: "udp",
			ServiceID: testID(t), ServiceName: "d-ss-udp", Protocol: "shadowsocks",
			LinkTransport: "udp", SecurityMode: "native",
			ClientOptions: sql.NullString{Valid: true, String: `{"method":"2022-blake3-aes-128-gcm"}`},
		},
	}
	raw, err := s.renderConfig(principal, 1, endpoints)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Outbounds) != 4 {
		t.Fatalf("unexpected rendered outbounds: %v", err)
	}
	alpn := cfg.Outbounds[0]["tls"].(map[string]any)["alpn"].([]any)
	if len(alpn) != 1 || alpn[0] != "h3" {
		t.Fatalf("hysteria tls.alpn = %v, want [h3]", alpn)
	}
	if cfg.Outbounds[1]["network"] != "tcp" {
		t.Fatalf("tcp-only shadowsocks network = %v, want tcp", cfg.Outbounds[1]["network"])
	}
	if cfg.Outbounds[2]["network"] != nil {
		t.Fatalf("multiplex shadowsocks network = %v, want nil", cfg.Outbounds[2]["network"])
	}
	if cfg.Outbounds[3]["network"] != "udp" {
		t.Fatalf("udp-only shadowsocks network = %v, want udp", cfg.Outbounds[3]["network"])
	}
}
