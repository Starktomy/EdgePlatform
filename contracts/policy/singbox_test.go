package policy

import (
	"strings"
	"testing"
)

func TestMasqueradePolicy(t *testing.T) {
	for _, site := range []Masquerade{
		{}, {Type: "file", Directory: "docs_v2-1"}, {Type: "string", Status: 204},
		{Content: "test\n", ContentType: "text/plain; charset=utf-8"},
		{Type: "proxy", URL: "https://www.example.test:443/docs/"},
	} {
		if !site.Valid() {
			t.Errorf("rejected %v", site)
		}
	}
	for _, site := range []Masquerade{
		{Type: "file", Directory: ".."}, {Type: "file", Directory: "dir/path"}, {Type: "file", Directory: "private", Content: "bad"},
		{Type: "string"}, {Type: "string", Status: 101}, {Status: 600}, {Content: "x\x00y"}, {Content: strings.Repeat("x", 4097)},
		{Content: "ok", ContentType: "text/plain\r\nSet-Cookie: value"}, {Content: "ok", ContentType: "invalid"},
		{Type: "proxy", URL: "http://www.example.test/"}, {Type: "proxy", URL: "https://127.0.0.1/"},
		{Type: "proxy", URL: "https://www.example.test?token=x"}, {Type: "proxy", URL: "https://host.local/"},
		{Type: "proxy", URL: "https://name:password@www.example.test/"}, {Type: "proxy", URL: "https://www.example.test:8443/"},
		{Type: "proxy", URL: "https://www.example.test/%0a"}, {Type: "other"},
	} {
		if site.Valid() {
			t.Errorf("accepted %v", site)
		}
	}
}

func TestSingBoxFeatureMatrix(t *testing.T) {
	for _, tc := range []struct {
		profile            Profile
		allowed, ktls, mux bool
	}{
		{Profile{Protocol: "trojan", Transport: "grpc", Security: "reality"}, true, false, true},
		{Profile{Protocol: "vless", Transport: "http", Security: "reality"}, true, false, true},
		{Profile{Protocol: "trojan", Transport: "ws", Security: "reality"}, false, false, false},
		{Profile{Protocol: "trojan", Transport: "tcp", Security: "none"}, false, false, false},
		{Profile{Protocol: "vless", Transport: "tcp", Security: "tls", Flow: "xtls-rprx-vision"}, true, false, false},
		{Profile{Protocol: "vmess", Transport: "tcp", Security: "tls"}, true, true, true},
		{Profile{Protocol: "anytls", Transport: "tcp", Security: "tls"}, true, true, false},
		{Profile{Protocol: "naive", Transport: "quic", Security: "tls"}, true, false, false},
		{Profile{Protocol: "shadowtls", Transport: "tcp", Security: "native"}, true, false, true},
		{Profile{Protocol: "shadowtls", Transport: "udp", Security: "native"}, false, false, false},
		{Profile{Protocol: "shadowsocks", Transport: "udp", Security: "native"}, true, false, false},
	} {
		p := tc.profile
		if _, ok := HandlerFor(p); ok != tc.allowed || ValidKernelTLS(p) != tc.ktls || ValidMultiplex(p) != tc.mux {
			t.Errorf("unexpected features for %+v", p)
		}
	}
	for _, tc := range []struct {
		profile Profile
		brutal  bool
	}{
		{Profile{Protocol: "vless", Transport: "tcp", Security: "tls"}, true},
		{Profile{Protocol: "shadowsocks", Transport: "tcp", Security: "native"}, true},
		{Profile{Protocol: "shadowtls", Transport: "tcp", Security: "native"}, true},
		{Profile{Protocol: "vless", Transport: "ws", Security: "tls"}, false},
		{Profile{Protocol: "trojan", Transport: "grpc", Security: "reality"}, false},
		{Profile{Protocol: "vless", Transport: "http", Security: "tls"}, false},
		{Profile{Protocol: "vless", Transport: "httpupgrade", Security: "tls"}, false},
		{Profile{Protocol: "vless", Transport: "tcp", Security: "tls", Flow: "xtls-rprx-vision"}, false},
	} {
		if ValidBrutal(tc.profile) != tc.brutal {
			t.Errorf("ValidBrutal(%+v) = %v, want %v", tc.profile, ValidBrutal(tc.profile), tc.brutal)
		}
	}
}
