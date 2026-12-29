package singbox

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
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

func testGrant(entitlement []byte) *access.Grant {
	id := make([]byte, 16)
	period := make([]byte, 16)
	id[0], period[0] = 1, 1
	copy(id[1:], entitlement[:15])
	copy(period[1:], entitlement[1:16])
	return &access.Grant{
		Id: id, EntitlementId: entitlement, PeriodId: period,
		ReservedUnits: 1 << 30, ValidUntilMs: time.Now().Add(2 * time.Hour).UnixMilli(), PolicyRevision: 1,
	}
}

func TestTrackerEnforcesSharedQuotaBeforeWriting(t *testing.T) {
	tracker := NewTracker()
	limit := limits.NewQuota(4)
	tracker.SetQuotaLimits(map[string]*limits.Quota{"alice": limit})
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	checked := tracker.RoutedConnection(context.Background(), client, adapter.InboundContext{User: "alice"}, nil, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 8)
		_, _ = peer.Read(buffer)
	}()
	n, err := checked.Write([]byte("abcd"))
	mustError(t, err)
	if n != 4 {
		t.Fatalf("first write = %d", n)
	}
	n, err = checked.Write([]byte("e"))
	if !errors.Is(err, ErrQuotaExceeded) || n != 0 {
		t.Fatalf("second write = %d, %v", n, err)
	}
	_ = checked.Close()
	<-done
}

func mustError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
