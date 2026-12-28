package singbox

import (
	"context"
	"reflect"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	dnslocal "github.com/sagernet/sing-box/dns/transport/local"
)

func testBoxContext(ctx context.Context, in *inbound.Registry, out *outbound.Registry) context.Context {
	dnsRegistry := dns.NewTransportRegistry()
	dnslocal.RegisterTransport(dnsRegistry)
	return box.Context(ctx, in, out, endpoint.NewRegistry(), dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
}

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
