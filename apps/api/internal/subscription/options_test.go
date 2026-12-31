package subscription

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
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
	for _, level := range []string{"DEFAULT", "OFF", "LOW", "MIDDLE", "HIGH"} {
		raw := `{"traffic_pattern":"CAE=","multiplexing":"MULTIPLEXING_` + level + `"}`
		if err := ValidateClientOptions("mieru", []byte(raw)); err != nil {
			t.Errorf("valid Mieru level %s: %v", level, err)
		}
	}
	for _, raw := range []string{`{}`, `{"traffic_pattern":"GgIQZA=="}`} {
		if err := ValidateClientOptions("mieru", []byte(raw)); err != nil {
			t.Errorf("valid Mieru options %s: %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{"traffic_pattern":"LOW_ENTROPY"}`,
		`{"traffic_pattern":"CAF="}`, // noncanonical Base64
		`{"traffic_pattern":"CA=="}`, // truncated seed
		`{"traffic_pattern":"GgEQ"}`, // truncated nested field
		`{"traffic_pattern":"GAA="}`, // wrong wire type for tcpFragment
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
