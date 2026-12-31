package singbox

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/mieru"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	singjson "github.com/sagernet/sing/common/json"
	"google.golang.org/protobuf/proto"
)

// TestAPIProtocolMatrix consumes the actual compiler and subscription outputs
// from TestCompilerCoversAllSubscriptionProtocols in tests/mariadb_ci.sh.
func TestAPIProtocolMatrix(t *testing.T) {
	dir := os.Getenv("EDGE_SINGBOX_MATRIX_DIR")
	if dir == "" {
		t.Skip("requires the MariaDB protocol matrix")
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var manifest artifact.Manifest
	if err := proto.Unmarshal(read("manifest.pb"), &manifest); err != nil {
		t.Fatal(err)
	}
	plan := manifest.GetProxy()
	if len(plan.GetInbounds()) != len(SupportedProtocols()) {
		t.Fatalf("unexpected number of API inbounds: %d", len(plan.GetInbounds()))
	}
	state := t.TempDir()
	_, fingerprint := quicCertificate(t, state)
	ports := make(map[uint16]bool)
	for _, in := range plan.Inbounds {
		if in.SecurityMode == "tls" {
			in.SealedCertificateRef = fingerprint
		}
		free := quicFreeTCPPort
		if in.Listener.Transport == artifact.Listener_UDP {
			free = quicFreeUDPPort
		}
		port := free(t)
		for ports[port] {
			port = free(t)
		}
		ports[port] = true
		in.Listener.Port = uint32(port)
	}
	target := netip.MustParseAddrPort("127.0.0.1:18082")
	now := time.Now()
	cfg, err := ParseConfig(plan, manifest.MachineId, manifest.Desired.Revision, manifest.ExpiresAtMs,
		time.UnixMilli(manifest.ExpiresAtMs), state, target, now)
	if err != nil {
		t.Fatal("worker rejected API plan", err)
	}
	cfg.PublicEgress = true
	// Validate the original options first. CI hosts need no kernel modules
	// to exercise credential installation and the listener lifecycle.
	if !accelerationAvailable(cfg.Inbounds) {
		for i := range cfg.Inbounds {
			o := &cfg.Inbounds[i].Options
			o.KernelTx, o.KernelRx = false, false
			o.BrutalEnabled, o.BrutalUpMbps, o.BrutalDownMbps = false, 0, 0
		}
	}
	rt, err := New(cfg, target, now)
	if err != nil {
		t.Fatal("worker could not start the API snapshot", err)
	}
	defer rt.Close()
	empty := copyConfig(cfg)
	empty.Users = nil
	if _, err := rt.Apply(empty, target, now); err != nil {
		t.Fatal("remove all credentials", err)
	}
	if _, err := rt.Apply(cfg, target, now); err != nil {
		t.Fatal("restore credentials", err)
	}
	for _, in := range cfg.Inbounds {
		if _, ok := rt.box.Inbound().Get(in.Tag); !ok {
			t.Errorf("missing %s listener after restore", in.Protocol)
		}
	}
	checkSubscription(t, read("subscription.json"), len(plan.Inbounds)+1) // ShadowTLS adds inner Shadowsocks.
}

func checkSubscription(t *testing.T, data []byte, want int) {
	t.Helper()
	in, out := inbound.NewRegistry(), outbound.NewRegistry()
	mixed.RegisterInbound(in)
	anytls.RegisterOutbound(out)
	hysteria.RegisterOutbound(out)
	hysteria2.RegisterOutbound(out)
	mieru.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	shadowtls.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	// Cronet is absent from the worker build. Parse Naive using its real
	// schema, then construct every other outbound without dialing any peers.
	outbound.Register[option.NaiveOutboundOptions](out, "naive", nil)
	ctx := testBoxContext(t.Context(), in, out)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatal("sing-box rejected the subscription", err)
	}
	if len(options.Outbounds) != want {
		t.Fatalf("got %d subscription outbounds, want %d", len(options.Outbounds), want)
	}
	options.Outbounds = slices.DeleteFunc(options.Outbounds, func(o option.Outbound) bool { return o.Type == "naive" })
	client, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal("initialize subscription outbounds", err)
	}
	client.Close()
}
