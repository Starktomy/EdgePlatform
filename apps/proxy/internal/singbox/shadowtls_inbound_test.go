package singbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

type shadowTLSTestTracker struct {
	*Tracker
	routed chan adapter.InboundContext
}

func (s *shadowTLSTestTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, rule adapter.Rule, out adapter.Outbound) net.Conn {
	s.routed <- metadata
	return s.Tracker.RoutedConnection(ctx, conn, metadata, rule, out)
}

func startTLSProtocolBox(t *testing.T, options rawOptions, tracker adapter.ConnectionTracker) *box.Box {
	t.Helper()
	in := inbound.NewRegistry()
	shadowtlsHandler{}.RegisterInbound(in)
	vlessHandler{}.RegisterInbound(in)
	trojanHandler{}.RegisterInbound(in)
	tuicHandler{}.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	shadowtls.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	ctx := testBoxContext(t.Context(), in, out)
	options.Log = map[string]any{"disabled": true}
	raw, err := json.Marshal(options)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: parsed})
	if err != nil {
		t.Fatal(err)
	}
	if tracker != nil {
		instance.Router().AppendTracker(tracker)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}

// Check the production handshake route before substituting a test-only local
// destination for both the handshake and the loopback echo server.
func startLocalHandshakeBox(t *testing.T, handshake *httptest.Server, raw, hello map[string]any, tracker adapter.ConnectionTracker) *box.Box {
	t.Helper()
	if hello["detour"] != publicOutboundTag || hello["server"] != "example.com" || hello["server_port"] != uint32(443) {
		t.Fatal("unexpected handshake route")
	}
	hello["server"], hello["server_port"] = "127.0.0.1", handshake.Listener.Addr().(*net.TCPAddr).Port
	return startTLSProtocolBox(t, rawOptions{
		Inbounds:  []map[string]any{raw},
		Outbounds: []map[string]any{{"type": "direct", "tag": publicOutboundTag, "inet4_bind_address": "127.0.0.1"}},
		Route:     map[string]any{"final": publicOutboundTag},
	}, tracker)
}

func echoThroughTLSBox(t *testing.T, client *box.Box, target uint16, payload string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := client.Outbound().Default().DialContext(ctx, "tcp", M.SocksaddrFromNetIP(netipAddrPortFromPort(target)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	return echoRoundTrip(conn, payload)
}

func shadowTLSTestUser(key string, outer, inner byte) User {
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{outer}, 32))
	ss := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{inner}, 16))
	return User{Protocol: "shadowtls", Key: key, Material: []byte(password + "\n" + ss)}
}

func TestShadowTLSV3ConnectionAndIdentity(t *testing.T) {
	handshake := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(handshake.Close)
	cert := handshake.Certificate()
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	target, stop := startEcho(t)
	t.Cleanup(stop)
	alice, bob := shadowTLSTestUser("alice", 1, 2), shadowTLSTestUser("bob", 3, 4)
	for _, test := range []struct {
		method string
		mux    bool
	}{
		{"aes-128-gcm", false},
		{"2022-blake3-aes-128-gcm", true},
	} {
		t.Run(test.method, func(t *testing.T) {
			in := Inbound{
				Tag: "singbox-01000000000000000000000000000000", Port: freePort(t),
				Protocol: "shadowtls", Transport: "tcp", Security: "native",
				Options: InboundOptions{
					Method: test.method, ShadowTLSHandshakeServer: "example.com",
					MultiplexEnabled: test.mux, MultiplexPadding: test.mux,
				},
			}
			if strings.HasPrefix(test.method, "2022-") {
				in.Options.ServerPassword = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 16))
			}
			raw, err := (shadowtlsHandler{}).BuildInbound(in, []User{alice, bob})
			if err != nil {
				t.Fatal(err)
			}
			hello := raw["handshake"].(map[string]any)
			tracker := &shadowTLSTestTracker{NewTracker(), make(chan adapter.InboundContext, 4)}
			server := startLocalHandshakeBox(t, handshake, raw, hello, tracker)
			if listeners := server.Inbound().Inbounds(); len(listeners) != 1 || listeners[0].Tag() != in.Tag {
				t.Fatal("expected just one listener with the original endpoint tag")
			}
			connect := func(outerUser, innerUser User) error {
				t.Helper()
				outer, _, _ := strings.Cut(string(outerUser.Material), "\n")
				_, inner, _ := strings.Cut(string(innerUser.Material), "\n")
				if in.Options.ServerPassword != "" {
					inner = in.Options.ServerPassword + ":" + inner
				}
				ss := map[string]any{
					"type": "shadowsocks", "tag": "ss", "network": "tcp", "server": "127.0.0.1", "server_port": in.Port,
					"method": test.method, "password": inner, "detour": "outer",
				}
				if test.mux {
					ss["multiplex"] = map[string]any{"enabled": true, "protocol": "smux", "padding": true}
				}
				client := startTLSProtocolBox(t, rawOptions{
					Outbounds: []map[string]any{ss, {
						"type": "shadowtls", "tag": "outer", "version": 3, "server": "127.0.0.1", "server_port": in.Port, "password": outer,
						"tls": map[string]any{"enabled": true, "server_name": cert.DNSNames[0], "certificate": []string{chain}},
					}},
					Route: map[string]any{"final": "ss"},
				}, nil)
				return echoThroughTLSBox(t, client, target, "hello")
			}
			if err := connect(alice, bob); err == nil {
				t.Fatal("accepted a mismatched credential pair")
			}
			if err := connect(alice, alice); err != nil {
				t.Fatal(err)
			}
			if len(tracker.routed) != 1 {
				t.Fatalf("routed %d connections, want 1", len(tracker.routed))
			}
			metadata := <-tracker.routed
			if metadata.Inbound != in.Tag || metadata.User != alice.Key || metadata.InboundType != "shadowsocks" {
				t.Fatalf("unexpected accounting identity %q, %q, %q", metadata.Inbound, metadata.User, metadata.InboundType)
			}
			waitEchoStats(t, &Runtime{tracker: tracker.Tracker}, alice.Key, "hello")
		})
	}
}

func TestShadowTLSV3RejectsAmbiguousCredentials(t *testing.T) {
	in := Inbound{Options: InboundOptions{Method: "aes-128-gcm", ShadowTLSHandshakeServer: "example.com"}}
	first := shadowTLSTestUser("alice", 1, 2)
	for name, other := range map[string]User{
		"same owner":              shadowTLSTestUser("alice", 3, 4),
		"same ShadowTLS password": shadowTLSTestUser("bob", 1, 4),
		"same Shadowsocks key":    shadowTLSTestUser("bob", 3, 2),
	} {
		if _, err := (shadowtlsHandler{}).BuildInbound(in, []User{first, other}); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}
