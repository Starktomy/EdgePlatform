//go:build with_utls

package singbox

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRealityTransportsLocalHandshake(t *testing.T) {
	handshake := httptest.NewUnstartedServer(http.NotFoundHandler())
	handshake.EnableHTTP2 = true
	handshake.Config.ErrorLog = log.New(io.Discard, "", 0)
	handshake.StartTLS()
	t.Cleanup(handshake.Close)
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	target, stop := startEcho(t)
	t.Cleanup(stop)
	const name = "example.com"
	const shortID = "0123456789abcdef"
	for _, protocol := range []string{"vless", "trojan"} {
		for _, transport := range []string{"tcp", "grpc", "http"} {
			t.Run(protocol+"/"+transport, func(t *testing.T) {
				in := Inbound{
					Tag: "singbox-01000000000000000000000000000000", Port: freePort(t),
					Protocol: protocol, Transport: transport, Security: "reality",
					Options: InboundOptions{
						RealityPrivateKey: base64.RawURLEncoding.EncodeToString(priv.Bytes()),
						RealityShortID:    []string{shortID}, RealityServerName: name, RealityHandshake: name,
						RealityMaxTimeDifference: "1m",
					},
				}
				switch transport {
				case "grpc":
					in.Options.GRPCService = "tun"
				case "http":
					in.Options.HTTPPath = "/tun"
				}
				u := User{Key: "alice", Protocol: protocol}
				clientOptions := map[string]any{
					"type": protocol, "tag": "client", "server": "127.0.0.1", "server_port": in.Port,
					"tls": map[string]any{
						"enabled": true, "server_name": name,
						"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
						"reality": map[string]any{"enabled": true, "public_key": pub, "short_id": shortID},
					},
				}
				if protocol == "trojan" {
					u.Material = alternativeMaterial(protocol)
					clientOptions["password"] = string(u.Material)
				} else {
					u.Material = []byte("11111111-1111-4111-8111-111111111111")
					clientOptions["uuid"] = string(u.Material)
				}
				handler, _ := ProtocolHandlerFor(protocol)
				raw, err := handler.BuildInbound(in, []User{u})
				if err != nil {
					t.Fatal(err)
				}
				if v, ok := raw["transport"]; ok {
					clientOptions["transport"] = v
				}
				reality := raw["tls"].(map[string]any)["reality"].(map[string]any)
				hello := reality["handshake"].(map[string]any)
				if reality["max_time_difference"] != "1m" {
					t.Fatal("unexpected Reality handshake configuration")
				}
				tracker := NewTracker()
				startLocalHandshakeBox(t, handshake, raw, hello, tracker)
				dial := func(short string) error {
					t.Helper()
					clientOptions["tls"].(map[string]any)["reality"].(map[string]any)["short_id"] = short
					client := startTLSProtocolBox(t, rawOptions{
						Outbounds: []map[string]any{clientOptions},
						Route:     map[string]any{"final": "client"},
					}, nil)
					return echoThroughTLSBox(t, client, target, "reality")
				}
				if err := dial("deadbeef"); err == nil {
					t.Fatal("accepted the wrong Reality short ID")
				}
				if err := dial(shortID); err != nil {
					t.Fatal(err)
				}
				waitEchoStats(t, &Runtime{tracker: tracker}, u.Key, "reality")
			})
		}
	}
}
