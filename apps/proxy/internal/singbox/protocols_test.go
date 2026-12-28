package singbox

import (
	"reflect"
	"testing"
)

func TestProtocolCapabilitiesAreExplicit(t *testing.T) {
	if got := SupportedProtocols(); !reflect.DeepEqual(got, []string{"anytls", "hysteria", "hysteria2", "mieru", "naive", "shadowsocks", "trojan", "tuic", "vless", "vmess"}) {
		t.Fatalf("supported protocols = %v", got)
	}
	planned := PlannedProtocols()
	for _, name := range planned {
		if name == "xhttp" || name == "splithttp" {
			t.Fatalf("Xray-only protocol in planned list: %v", planned)
		}
	}
	for _, want := range []string{"shadowsocks", "vmess", "trojan", "hysteria", "hysteria2", "tuic", "naive", "anytls", "mieru"} {
		found := false
		for _, name := range planned {
			if name == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing planned protocol %q in %v", want, planned)
		}
	}
}
