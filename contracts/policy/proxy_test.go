package policy

import "testing"

func TestAdmission(t *testing.T) {
	for _, c := range []struct {
		p    Profile
		want Handler
	}{
		{Profile{Protocol: "vless", Transport: "tcp", Security: "reality", Flow: "xtls-rprx-vision"}, SingBox},
		{Profile{Protocol: "vmess", Transport: "ws", Security: "tls"}, SingBox},
		{Profile{Protocol: "http", Transport: "tcp", Security: "tls"}, Forward},
		{Profile{Protocol: "socks5", Transport: "tcp", Security: "none"}, Forward},
		{Profile{Protocol: "vless", Transport: "xhttp", Security: "tls"}, ""},
		{Profile{Protocol: "vless", Transport: "splithttp", Security: "tls"}, ""},
		{Profile{Protocol: "vless", Transport: "tcp", Security: "unsupported"}, ""},
		{Profile{Protocol: "vless", Transport: "tcp", Security: "tls", Flow: "unknown"}, ""},
		{Profile{Protocol: "trojan", Transport: "tcp", Security: "none"}, ""},
		{Profile{Protocol: "http", Transport: "tcp", Security: "tls", UDP: true}, ""},
		{Profile{}, ""},
	} {
		got, ok := HandlerFor(c.p)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%+v got %q valid=%t", c.p, got, ok)
		}
	}
}
