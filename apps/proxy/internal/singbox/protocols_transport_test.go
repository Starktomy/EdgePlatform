package singbox

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"google.golang.org/protobuf/proto"
)

func protoInbound(protocol, transport, security string) *artifact.Inbound {
	return &artifact.Inbound{
		EndpointId: []byte("endpoint-1234567"), RealmId: []byte("realm---12345678"),
		Protocol: protocol, LinkTransport: transport, SecurityMode: security,
		RequireDisconnect: true, RequireAccounting: true,
		Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 43123, Transport: artifact.Listener_TCP},
		Singbox:  &artifact.SingBoxOptions{},
	}
}

func TestProtocolTransportMaps(t *testing.T) {
	tests := []struct {
		protocol, transport, security string
		options                       InboundOptions
		wantType                      string
	}{
		{"vless", "ws", "none", InboundOptions{WSPath: "/ws", HTTPHost: []string{"ws.example"}}, "ws"},
		{"vless", "grpc", "none", InboundOptions{GRPCService: "edge-core"}, "grpc"},
		{"vless", "http", "none", InboundOptions{HTTPPath: "/h2"}, "http"},
		{"vless", "httpupgrade", "none", InboundOptions{HTTPPath: "/upgrade"}, "httpupgrade"},
		{"vmess", "ws", "none", InboundOptions{WSPath: "/vm"}, "ws"},
		{"vmess", "grpc", "none", InboundOptions{GRPCService: "vm-core"}, "grpc"},
		{"trojan", "ws", "tls", InboundOptions{WSPath: "/tr"}, "ws"},
		{"trojan", "httpupgrade", "tls", InboundOptions{HTTPPath: "/tu"}, "httpupgrade"},
	}
	for _, test := range tests {
		t.Run(test.protocol+"_"+test.transport, func(t *testing.T) {
			handler, ok := ProtocolHandlerFor(test.protocol)
			if !ok {
				t.Fatal("protocol not registered")
			}
			in := Inbound{EndpointID: [16]byte{1}, RealmID: [16]byte{2}, Tag: "test-" + test.protocol,
				Port: 43123, Protocol: test.protocol, Transport: test.transport, Security: test.security, Options: test.options}
			material := []byte("11111111-1111-4111-8111-111111111111")
			if test.protocol == "trojan" {
				material = []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x17}, 32)))
				in.CertPath, in.KeyPath = "/private/site.crt", "/private/site.key"
			}
			raw := &artifact.Inbound{
				EndpointId: in.EndpointID[:], RealmId: in.RealmID[:], Protocol: in.Protocol,
				LinkTransport: in.Transport, SecurityMode: in.Security, RequireDisconnect: true,
				RequireAccounting: true, Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: uint32(in.Port), Transport: artifact.Listener_TCP},
				Singbox: &artifact.SingBoxOptions{
					WsPath: in.Options.WSPath, GrpcService: in.Options.GRPCService,
					HttpPath: in.Options.HTTPPath, HttpHost: in.Options.HTTPHost,
				},
			}
			if err := handler.ValidateInbound(raw); err != nil {
				t.Fatalf("ValidateInbound: %v", err)
			}
			user := User{Key: "test-user", Protocol: in.Protocol, Material: material}
			built, err := handler.BuildInbound(in, []User{user})
			if err != nil {
				t.Fatalf("BuildInbound: %v", err)
			}
			transport, ok := built["transport"].(map[string]any)
			if !ok || transport["type"] != test.wantType {
				t.Fatalf("transport = %#v", built["transport"])
			}
			if test.security == "tls" {
				tlsOptions, ok := built["tls"].(map[string]any)
				if !ok || tlsOptions["enabled"] != true {
					t.Fatalf("tls = %#v", built["tls"])
				}
			}
		})
	}
}

func TestProtocolTransportStartsInRuntime(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := makeCert(t, dir)
	for _, tc := range []struct {
		protocol, transport, security string
		options                       InboundOptions
	}{
		{"vless", "ws", "none", InboundOptions{WSPath: "/ws", HTTPHost: []string{"ws.example"}}},
		{"vless", "grpc", "none", InboundOptions{GRPCService: "vless-core"}},
		{"vless", "http", "none", InboundOptions{HTTPPath: "/vless"}},
		{"vless", "httpupgrade", "none", InboundOptions{HTTPPath: "/vless-up"}},
		{"vmess", "ws", "tls", InboundOptions{WSPath: "/vm"}},
		{"vmess", "grpc", "tls", InboundOptions{GRPCService: "vmess-core"}},
		{"trojan", "ws", "tls", InboundOptions{WSPath: "/tr"}},
		{"trojan", "httpupgrade", "tls", InboundOptions{HTTPPath: "/tr-up"}},
	} {
		t.Run(tc.protocol+"_"+tc.transport, func(t *testing.T) {
			port := freePort(t)
			handler, _ := ProtocolHandlerFor(tc.protocol)
			var material []byte
			switch tc.protocol {
			case "vmess":
				material = []byte("11111111-1111-4111-8111-111111111111")
			case "trojan":
				material = []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x17}, 32)))
			}
			if tc.protocol == "vless" {
				material = []byte("11111111-1111-4111-8111-111111111111")
			}
			in := Inbound{EndpointID: [16]byte{1}, RealmID: [16]byte{2}, Tag: "start-test", Port: port,
				Protocol: tc.protocol, Transport: tc.transport, Security: tc.security, Options: tc.options,
				CertPath: certPath, KeyPath: keyPath}
			validation := &artifact.Inbound{EndpointId: in.EndpointID[:], RealmId: in.RealmID[:],
				Protocol: in.Protocol, LinkTransport: in.Transport, SecurityMode: in.Security,
				RequireDisconnect: true, RequireAccounting: true,
				Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: uint32(port), Transport: artifact.Listener_TCP},
				Singbox: &artifact.SingBoxOptions{WsPath: tc.options.WSPath, GrpcService: tc.options.GRPCService,
					HttpPath: tc.options.HTTPPath, HttpHost: tc.options.HTTPHost}}
			if err := handler.ValidateInbound(validation); err != nil {
				t.Fatalf("ValidateInbound: %v", err)
			}
			cfg := &Config{
				Inbounds: []Inbound{in}, Revoked: map[string]uint64{}, Until: time.Now().Add(time.Hour),
				Users: []User{{Key: "test-user:1", Protocol: tc.protocol, Material: material,
					Endpoints: map[string]struct{}{hex.EncodeToString(in.EndpointID[:]): {}},
					From:      time.Now().Add(-time.Minute), Until: time.Now().Add(time.Hour)}},
			}
			runtime, err := New(cfg, netip.MustParseAddrPort("127.0.0.1:9"), time.Now())
			if err != nil {
				t.Fatalf("server start: %v", err)
			}
			runtime.Close()
		})
	}
}

func TestVLESSRealityOptionsAndTransportRejections(t *testing.T) {
	private := bytes.Repeat([]byte{0x31}, 32)
	public := bytes.Repeat([]byte{0x41}, 32)
	in := Inbound{EndpointID: [16]byte{1}, RealmID: [16]byte{2}, Tag: "reality", Port: 43123,
		Protocol: "vless", Transport: "tcp", Security: "reality", Options: InboundOptions{
			RealityPrivateKey: base64.RawURLEncoding.EncodeToString(private),
			RealityShortID:    []string{hex.EncodeToString(public[:8])},
			RealityHandshake:  "example.com:443", RealityServerName: "example.com",
		}}
	handler, _ := ProtocolHandlerFor("vless")
	raw := &artifact.Inbound{EndpointId: in.EndpointID[:], RealmId: in.RealmID[:], Protocol: "vless",
		LinkTransport: "tcp", SecurityMode: "reality", RequireDisconnect: true, RequireAccounting: true,
		Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 43123, Transport: artifact.Listener_TCP},
		Singbox: &artifact.SingBoxOptions{RealityPrivateKey: in.Options.RealityPrivateKey, RealityShortId: in.Options.RealityShortID,
			RealityHandshakeServer: "example.com:443", RealityServerName: "example.com"}}
	if err := handler.ValidateInbound(raw); err != nil {
		t.Fatalf("valid reality rejected: %v", err)
	}
	built, err := handler.BuildInbound(in, []User{{Key: "u", Protocol: "vless", Material: []byte("11111111-1111-4111-8111-111111111111")}})
	if err != nil {
		t.Fatal(err)
	}
	tlsOptions := built["tls"].(map[string]any)
	reality := tlsOptions["reality"].(map[string]any)
	handshake := reality["handshake"].(map[string]any)
	if reality["private_key"] != in.Options.RealityPrivateKey || handshake["server"] != "example.com" ||
		handshake["detour"] != publicOutboundTag || handshake["server_port"] != uint32(443) {
		t.Fatal("missing restricted REALITY handshake dialer")
	}
	for _, host := range []string{"127.0.0.1", "[::1]", "service.internal", "example.com:8443", "localhost", ""} {
		blocked := proto.Clone(raw).(*artifact.Inbound)
		blocked.Singbox.RealityHandshakeServer = host
		blocked.Singbox.RealityServerName = host
		if handler.ValidateInbound(blocked) == nil {
			t.Fatalf("unsafe handshake host %q accepted", host)
		}
	}
	alternate := proto.Clone(raw).(*artifact.Inbound)
	alternate.Singbox.RealityHandshakePort = 8443
	if handler.ValidateInbound(alternate) == nil {
		t.Fatal("unapproved handshake port accepted")
	}
	if r, err := compile(&Config{Inbounds: []Inbound{in}}, netip.MustParseAddrPort("127.0.0.1:9"), time.Now(), nil); err == nil {
		r.Close()
		t.Fatal("handshake configured without public egress")
	}
	bad := proto.Clone(raw).(*artifact.Inbound)
	bad.Singbox = &artifact.SingBoxOptions{RealityPrivateKey: "too-short", RealityShortId: []string{"01"}}
	if err := handler.ValidateInbound(bad); err == nil {
		t.Fatal("invalid reality key accepted")
	}
	badFlow := proto.Clone(raw).(*artifact.Inbound)
	badFlow.FlowKey = "xtls-rprx-vision"
	badFlow.LinkTransport = "ws"
	if err := handler.ValidateInbound(badFlow); err == nil {
		t.Fatal("flow on ws accepted")
	}
}

func TestVLESSAndVMessTransportConnections(t *testing.T) {
	uuid := "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		protocol, transport string
		options             InboundOptions
		client              map[string]any
	}{
		{"vless", "ws", InboundOptions{WSPath: "/ws"}, map[string]any{"type": "ws", "path": "/ws"}},
		{"vless", "httpupgrade", InboundOptions{HTTPPath: "/up"}, map[string]any{"type": "httpupgrade", "path": "/up"}},
		{"vmess", "ws", InboundOptions{WSPath: "/vm"}, map[string]any{"type": "ws", "path": "/vm"}},
	} {
		t.Run(tc.protocol+"_"+tc.transport, func(t *testing.T) {
			targetPort, stop := startEcho(t)
			defer stop()
			serverPort := freePort(t)
			target := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort))
			in := Inbound{EndpointID: [16]byte{1}, RealmID: [16]byte{2}, Tag: "transport-test", Port: serverPort,
				Protocol: tc.protocol, Transport: tc.transport, Security: "none", Options: tc.options}
			cfg := &Config{Inbounds: []Inbound{in}, Revoked: map[string]uint64{}, Until: time.Now().Add(time.Hour),
				Users: []User{{Key: "test-user:1", Protocol: tc.protocol, Material: []byte(uuid),
					Endpoints: map[string]struct{}{hex.EncodeToString(in.EndpointID[:]): {}},
					From:      time.Now().Add(-time.Minute), Until: time.Now().Add(time.Hour)}}}
			server, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			clientOutbound := map[string]any{
				"type": tc.protocol, "tag": tc.protocol + "-out", "server": "127.0.0.1", "server_port": serverPort,
				"transport": tc.client,
			}
			if tc.protocol == "vmess" {
				clientOutbound["uuid"] = uuid
				clientOutbound["security"] = "auto"
			} else {
				clientOutbound["uuid"] = uuid
			}
			clientPort := freePort(t)
			_ = startProtocolClient(t, clientPort, clientOutbound, func(registry *outbound.Registry) {
				switch tc.protocol {
				case "vless":
					vless.RegisterOutbound(registry)
				case "vmess":
					vmess.RegisterOutbound(registry)
				}
			})
			conn, err := socksDial(clientPort, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := echoRoundTrip(conn, tc.protocol+"-"+tc.transport); err != nil {
				t.Fatalf("transport connection: %v", err)
			}
		})
	}
}

func TestShadowsocksClassicAnd2022Options(t *testing.T) {
	handler, _ := ProtocolHandlerFor("shadowsocks")
	userKey := bytes.Repeat([]byte{0x24}, 16)
	for _, tc := range []struct {
		method, serverPassword string
		hasRootPassword        bool
	}{
		{"aes-128-gcm", "", false},
		{"2022-blake3-aes-128-gcm", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x23}, 16)), true},
	} {
		raw := protoInbound("shadowsocks", "tcp", "native")
		raw.Listener.Transport = artifact.Listener_TCP
		raw.Singbox.Method = tc.method
		raw.Singbox.ServerPassword = tc.serverPassword
		if err := handler.ValidateInbound(raw); err != nil {
			t.Fatalf("%s: %v", tc.method, err)
		}
		in := Inbound{EndpointID: [16]byte{1}, RealmID: [16]byte{2}, Tag: "ss", Port: 43123,
			Protocol: "shadowsocks", Transport: "tcp", Security: "native",
			Options: InboundOptions{Method: tc.method, ServerPassword: tc.serverPassword}}
		built, err := handler.BuildInbound(in, []User{{Key: "u", Protocol: "shadowsocks", Material: userKey}})
		if err != nil {
			t.Fatal(err)
		}
		_, has := built["password"]
		if has != tc.hasRootPassword {
			t.Fatalf("%s root password presence = %v", tc.method, has)
		}
	}
}

func TestParseConfigCopiesProtocolOptions(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	machine := []byte("0123456789abcdef")
	in := protoInbound("shadowsocks", "tcp", "native")
	in.Singbox.Method = "2022-blake3-aes-128-gcm"
	in.Singbox.ServerPassword = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x23}, 16))
	in.EndpointId = []byte("endpoint-1234567")
	in.RealmId = []byte("realm---12345678")
	plan := &artifact.ProxyPlan{
		Inbounds: []*artifact.Inbound{in},
		Access: &access.AccessBundle{
			AssignmentId: machine, Revision: 1, FullSnapshot: true, ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
			Grants: []*access.Grant{testGrant([]byte("entitlement-1234"))},
			Upsert: []*access.Binding{{
				PrincipalId: []byte("principal-123456"), CredentialId: []byte("credential-12345"),
				EntitlementId: []byte("entitlement-1234"), RealmId: in.RealmId, Generation: 1,
				EndpointIds: [][]byte{in.EndpointId}, ValidFromMs: now.Add(-time.Minute).UnixMilli(),
				ValidUntilMs: now.Add(time.Hour).UnixMilli(),
				Identity: &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: "shadowsocks",
					SealedMaterial: bytes.Repeat([]byte{0x24}, 16)}},
			}},
		},
	}
	cfg, err := ParseConfig(plan, machine, 1, now.Add(time.Hour).UnixMilli(), now.Add(time.Hour), dir,
		netip.MustParseAddrPort("127.0.0.1:9"), now)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Inbounds[0].Options.Method != in.Singbox.Method || !bytes.Equal(cfg.Users[0].Material, bytes.Repeat([]byte{0x24}, 16)) {
		t.Fatalf("options/material not copied: %+v %+v", cfg.Inbounds[0].Options, cfg.Users[0].Material)
	}
}

func TestParseConfigAllowsSamePrincipalAcrossProtocols(t *testing.T) {
	now := time.Now()
	machine := bytes.Repeat([]byte{0x11}, 16)
	realm := bytes.Repeat([]byte{0x22}, 16)
	principal := bytes.Repeat([]byte{0x33}, 16)
	credential := bytes.Repeat([]byte{0x44}, 16)
	entitlement := bytes.Repeat([]byte{0x55}, 16)
	vless := protoInbound("vless", "tcp", "none")
	vless.EndpointId = bytes.Repeat([]byte{0x01}, 16)
	vless.RealmId = realm
	ss := protoInbound("shadowsocks", "tcp", "native")
	ss.EndpointId = bytes.Repeat([]byte{0x02}, 16)
	ss.RealmId = realm
	ss.Listener.Port = 43124
	ss.Singbox.Method = "aes-128-gcm"
	plan := &artifact.ProxyPlan{
		Inbounds: []*artifact.Inbound{vless, ss},
		Access: &access.AccessBundle{
			AssignmentId: machine, Revision: 1, FullSnapshot: true, ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
			Grants: []*access.Grant{testGrant(entitlement)},
			Upsert: []*access.Binding{
				{PrincipalId: principal, CredentialId: credential, EntitlementId: entitlement, RealmId: realm, Generation: 1,
					EndpointIds: [][]byte{vless.EndpointId}, ValidFromMs: now.Add(-time.Minute).UnixMilli(), ValidUntilMs: now.Add(time.Hour).UnixMilli(),
					Identity: &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: "vless",
						SealedMaterial: []byte("11111111-1111-4111-8111-111111111111")}}},
				{PrincipalId: principal, CredentialId: credential, EntitlementId: entitlement, RealmId: realm, Generation: 1,
					EndpointIds: [][]byte{ss.EndpointId}, ValidFromMs: now.Add(-time.Minute).UnixMilli(), ValidUntilMs: now.Add(time.Hour).UnixMilli(),
					Identity: &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: "shadowsocks",
						SealedMaterial: bytes.Repeat([]byte{0x45}, 16)}}},
			},
		},
	}
	cfg, err := ParseConfig(plan, machine, 1, now.Add(time.Hour).UnixMilli(), now.Add(time.Hour), t.TempDir(),
		netip.MustParseAddrPort("127.0.0.1:9"), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Users) != 2 || cfg.Users[0].Key == cfg.Users[1].Key || !bytes.Equal(cfg.Users[0].Principal[:], principal) || !bytes.Equal(cfg.Users[1].Principal[:], principal) {
		t.Fatalf("users = %+v", cfg.Users)
	}
}
