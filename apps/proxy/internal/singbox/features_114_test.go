package singbox

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/proxyidentity"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSingBox114InboundValidationRejections(t *testing.T) {
	ep := bytes.Repeat([]byte{1}, 16)
	realm := bytes.Repeat([]byte{2}, 16)
	cert := bytes.Repeat([]byte{3}, 32)
	privScalar := bytes.Repeat([]byte{4}, 32)
	privKey, err := ecdh.X25519().NewPrivateKey(privScalar)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(privKey.Bytes())
	_, echKey, err := proxyidentity.DeriveECH(bytes.Repeat([]byte{5}, 32), ep, "outer.example.test")
	if err != nil {
		t.Fatal(err)
	}

	baseVLESS := func() *artifact.Inbound {
		return &artifact.Inbound{
			EndpointId: ep, RealmId: realm, Protocol: "vless", LinkTransport: "tcp",
			SecurityMode: "tls", RequireDisconnect: true, RequireAccounting: true,
			SealedCertificateRef: cert,
			Listener:             &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 18080, Transport: artifact.Listener_TCP},
			Singbox:              &artifact.SingBoxOptions{},
		}
	}

	// ECH + Reality must fail.
	in := baseVLESS()
	in.SecurityMode = "reality"
	in.SealedCertificateRef = nil
	in.Singbox = &artifact.SingBoxOptions{
		RealityPrivateKey: privB64, RealityShortId: []string{"01020304"},
		RealityHandshakeServer: "example.com", RealityServerName: "example.com",
		EchKey: echKey,
	}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted ECH with Reality")
	}

	// kTLS + WS must fail.
	in = baseVLESS()
	in.LinkTransport = "ws"
	in.Singbox = &artifact.SingBoxOptions{WsPath: "/ws", KernelTx: true}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted kTLS with WebSocket")
	}

	// kTLS + Multiplex must fail.
	in = baseVLESS()
	in.Singbox = &artifact.SingBoxOptions{KernelTx: true, MultiplexEnabled: true}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted kTLS with Multiplex")
	}

	// Vision + Multiplex must fail.
	in = baseVLESS()
	in.FlowKey = "xtls-rprx-vision"
	in.Singbox = &artifact.SingBoxOptions{MultiplexEnabled: true}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted Vision with Multiplex")
	}

	// Brutal without Multiplex must fail.
	in = baseVLESS()
	in.Singbox = &artifact.SingBoxOptions{BrutalEnabled: true, BrutalUpMbps: 100, BrutalDownMbps: 100}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted Brutal without Multiplex")
	}

	// Brutal over non-TCP transports (WS, gRPC) must fail.
	in = baseVLESS()
	in.LinkTransport = "ws"
	in.Singbox = &artifact.SingBoxOptions{WsPath: "/ws", MultiplexEnabled: true, BrutalEnabled: true, BrutalUpMbps: 100, BrutalDownMbps: 100}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted Brutal over WebSocket")
	}
	in = baseVLESS()
	in.LinkTransport = "grpc"
	in.Singbox = &artifact.SingBoxOptions{GrpcService: "tun", MultiplexEnabled: true, BrutalEnabled: true, BrutalUpMbps: 100, BrutalDownMbps: 100}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted Brutal over gRPC")
	}

	// Invalid RealityMaxTimeDifference must fail.
	in = baseVLESS()
	in.SecurityMode = "reality"
	in.SealedCertificateRef = nil
	in.Singbox = &artifact.SingBoxOptions{
		RealityPrivateKey: privB64, RealityShortId: []string{"01020304"},
		RealityHandshakeServer: "example.com", RealityServerName: "example.com",
		RealityMaxTimeDifference: "10h",
	}
	if err := (vlessHandler{}).ValidateInbound(in); err == nil {
		t.Fatal("accepted excessive reality_max_time_difference")
	}

	// Invalid Hysteria2 Masquerade status must fail.
	h2 := &artifact.Inbound{
		EndpointId: ep, RealmId: realm, Protocol: "hysteria2", LinkTransport: "quic",
		SecurityMode: "tls", RequireDisconnect: true, RequireAccounting: true, Udp: true,
		SealedCertificateRef: cert,
		Listener:             &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 18443, Transport: artifact.Listener_UDP},
		Singbox:              &artifact.SingBoxOptions{MasqueradeStatus: 999},
	}
	if err := (hysteria2Handler{}).ValidateInbound(h2); err == nil {
		t.Fatal("accepted invalid masquerade_status")
	}

	// Invalid ShadowTLS handshake host must fail.
	st := &artifact.Inbound{
		EndpointId: ep, RealmId: realm, Protocol: "shadowtls", LinkTransport: "tcp",
		SecurityMode: "native", RequireDisconnect: true, RequireAccounting: true,
		Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 18444, Transport: artifact.Listener_TCP},
		Singbox:  &artifact.SingBoxOptions{Method: "aes-128-gcm", ShadowtlsHandshakeServer: "127.0.0.1"},
	}
	if err := (shadowtlsHandler{}).ValidateInbound(st); err == nil {
		t.Fatal("accepted IP as ShadowTLS handshake server")
	}
}

func TestMieruTrafficPatternValidation(t *testing.T) {
	in := &artifact.Inbound{
		EndpointId: make([]byte, 16), RealmId: make([]byte, 16), Protocol: "mieru", LinkTransport: "udp",
		SecurityMode: "native", RequireDisconnect: true, RequireAccounting: true,
		Listener: &artifact.Listener{Port: 18445, Transport: artifact.Listener_UDP},
		Singbox:  &artifact.SingBoxOptions{MieruTransport: "UDP"},
	}
	for _, pattern := range []string{"", "CAE=", "GgIQZA=="} {
		in.Singbox.TrafficPattern = pattern
		if err := (mieruHandler{}).ValidateInbound(in); err != nil {
			t.Errorf("valid pattern %q: %v", pattern, err)
		}
	}
	// GgIQZQ== encodes tcpFragment.maxSleepMs=101, above the limit of 100.
	for _, pattern := range []string{"LOW_ENTROPY", "CA==", "CA\nE=", "GgIQZQ=="} {
		in.Singbox.TrafficPattern = pattern
		if err := (mieruHandler{}).ValidateInbound(in); err == nil {
			t.Errorf("accepted invalid pattern %q", pattern)
		}
	}
}

func TestSingBox114FeaturesRealRuntimeStartup(t *testing.T) {
	dir := t.TempDir()
	certPath, _ := quicCertificate(t, dir)
	keyPath := strings.TrimSuffix(certPath, ".crt") + ".key"

	secret := bytes.Repeat([]byte{0x42}, 32)
	ep := func(b byte) [16]byte { return bytes16(b) }
	ep1 := ep(1)
	_, echKey, err := proxyidentity.DeriveECH(secret, ep1[:], "outer.example.test")
	if err != nil {
		t.Fatal(err)
	}
	serverKey := make([]byte, 16)
	_, _ = rand.Read(serverKey)
	serverKeyB64 := base64.StdEncoding.EncodeToString(serverKey)

	privKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privB64 := base64.RawURLEncoding.EncodeToString(privKey.Bytes())

	vlessPort := quicFreeTCPPort(t)
	trojanPort := quicFreeTCPPort(t)
	h2Port := quicFreeUDPPort(t)
	tuicPort := quicFreeUDPPort(t)
	naivePort := quicFreeUDPPort(t)
	stlsPort := quicFreeTCPPort(t)

	now := time.Now()
	until := now.Add(time.Hour)
	target := netip.MustParseAddrPort("127.0.0.1:18082")

	mkUser := func(key, proto string, epID [16]byte, mat []byte) User {
		return User{
			Key: key, Protocol: proto, Material: mat,
			Grant: ep(0x10), PolicyID: ep(0x20), Principal: ep(0x30), Credential: ep(0x40), Entitlement: ep(0x50),
			Generation: 1, EntitlementRevision: 1, Policy: limits.Policy{},
			Endpoints: map[string]struct{}{hex.EncodeToString(epID[:]): {}},
			From:      now.Add(-time.Minute), Until: until,
		}
	}

	ep30, ep40 := ep(0x30), ep(0x40)
	stlsMat, err := proxyidentity.WorkerMaterial("shadowtls", "2022-blake3-aes-128-gcm", secret,
		hex.EncodeToString(ep30[:]), hex.EncodeToString(ep40[:]), 1)
	if err != nil {
		t.Fatal(err)
	}

	tagFor := func(b byte) string {
		v := ep(b)
		return "singbox-" + hex.EncodeToString(v[:])
	}
	cfg := &Config{
		PublicEgress: true,
		Until:        until,
		Inbounds: []Inbound{
			{
				EndpointID: ep(1), Tag: tagFor(1), RealmID: ep(9),
				Port: vlessPort, Protocol: "vless", Transport: "tcp", Security: "tls",
				CertPath: certPath, KeyPath: keyPath,
				Options: InboundOptions{
					ECHKey: echKey, MultiplexEnabled: true, MultiplexPadding: true,
					BrutalEnabled: true, BrutalUpMbps: 100, BrutalDownMbps: 200,
				},
			},
			{
				EndpointID: ep(2), Tag: tagFor(2), RealmID: ep(9),
				Port: trojanPort, Protocol: "trojan", Transport: "grpc", Security: "reality",
				Options: InboundOptions{
					GRPCService: "tun", RealityPrivateKey: privB64, RealityShortID: []string{"01020304"},
					RealityHandshake: "example.com", RealityServerName: "example.com",
					RealityMaxTimeDifference: "1m",
				},
			},
			{
				EndpointID: ep(3), Tag: tagFor(3), RealmID: ep(9),
				Port: h2Port, Protocol: "hysteria2", Transport: "quic", Security: "tls",
				CertPath: certPath, KeyPath: keyPath,
				Options: InboundOptions{
					Obfs: "salamander", ObfsPassword: "obfs-secret-password",
					MasqueradeStatus: 200, MasqueradeContentType: "text/plain", MasqueradeContent: "ok",
				},
			},
			{
				EndpointID: ep(4), Tag: tagFor(4), RealmID: ep(9),
				Port: tuicPort, Protocol: "tuic", Transport: "quic", Security: "tls",
				CertPath: certPath, KeyPath: keyPath,
				Options: InboundOptions{CongestionControl: "bbr", ZeroRTTHandshake: true},
			},
			{
				EndpointID: ep(5), Tag: tagFor(5), RealmID: ep(9),
				Port: naivePort, Protocol: "naive", Transport: "quic", Security: "tls",
				CertPath: certPath, KeyPath: keyPath,
				Options: InboundOptions{CongestionControl: "bbr"},
			},
			{
				EndpointID: ep(6), Tag: tagFor(6), RealmID: ep(9),
				Port: stlsPort, Protocol: "shadowtls", Transport: "tcp", Security: "native",
				Options: InboundOptions{
					Method: "2022-blake3-aes-128-gcm", ServerPassword: serverKeyB64,
					ShadowTLSHandshakeServer: "example.com", MultiplexEnabled: true,
				},
			},
			{
				EndpointID: ep(8), Tag: tagFor(8), RealmID: ep(9),
				Port: quicFreeUDPPort(t), Protocol: "mieru", Transport: "udp", Security: "native",
				Options: InboundOptions{MieruTransport: "UDP", TrafficPattern: "CAE="},
			},
		},
		Users: []User{
			mkUser("u-vless", "vless", ep(1), []byte("00000000-0000-4000-8000-000000000001")),
			mkUser("u-trojan", "trojan", ep(2), quicMaterial("hysteria2")),
			mkUser("u-h2", "hysteria2", ep(3), quicMaterial("hysteria2")),
			mkUser("u-tuic", "tuic", ep(4), quicMaterial("tuic")),
			mkUser("u-naive", "naive", ep(5), []byte("alice\n"+string(quicMaterial("hysteria2")))),
			mkUser("u-stls", "shadowtls", ep(6), stlsMat),
			mkUser("u-mieru", "mieru", ep(8), []byte("bob\n"+string(quicMaterial("hysteria2")))),
		},
	}
	mux, err := (vlessHandler{}).BuildInbound(cfg.Inbounds[0], cfg.Users[:1])
	if err != nil {
		t.Fatal(err)
	}
	brutal := mux["multiplex"].(map[string]any)["brutal"].(map[string]any)
	if brutal["enabled"] != true || brutal["up_mbps"] != uint32(100) || brutal["down_mbps"] != uint32(200) {
		t.Fatal("incorrect TCP Brutal options")
	}
	if !accelerationAvailable(cfg.Inbounds) {
		if rt, err := New(cfg, target, now); err == nil {
			rt.Close()
			t.Fatal("accepted TCP Brutal without kernel support")
		}
		o := &cfg.Inbounds[0].Options
		o.BrutalEnabled, o.BrutalUpMbps, o.BrutalDownMbps = false, 0, 0
	}
	if !RealitySupported {
		if rt, err := New(cfg, target, now); err == nil {
			rt.Close()
			t.Fatal("accepted Reality without the required TLS implementation")
		}
		cfg.Inbounds = append(cfg.Inbounds[:1], cfg.Inbounds[2:]...)
	}

	// Verify kTLS options serialize cleanly in BuildInbound.
	ktlsMap, err := (vlessHandler{}).BuildInbound(Inbound{
		EndpointID: ep(7), Tag: "singbox-ktls", RealmID: ep(9), Port: vlessPort,
		Protocol: "vless", Transport: "tcp", Security: "tls", CertPath: certPath, KeyPath: keyPath,
		Options: InboundOptions{KernelTx: true, KernelRx: true},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsObj := ktlsMap["tls"].(map[string]any)
	if tlsObj["kernel_tx"] != true || tlsObj["kernel_rx"] != true {
		t.Fatalf("missing kTLS flags in BuildInbound: %+v", tlsObj)
	}

	for _, inbound := range cfg.Inbounds {
		t.Run(inbound.Protocol, func(t *testing.T) {
			sub := *cfg
			sub.Inbounds = []Inbound{inbound}
			rt, err := New(&sub, target, now)
			if err != nil {
				t.Fatalf("sing-box New failed for %s: %v", inbound.Protocol, err)
			}
			rt.Close()
		})
	}
	rt, err := New(cfg, target, now)
	if err != nil {
		t.Fatalf("sing-box New failed for 1.14 features: %v", err)
	}
	defer rt.Close()
	empty := copyConfig(cfg)
	empty.Users = nil
	if _, err := rt.Apply(empty, target, now); err != nil {
		t.Fatalf("clear mixed snapshot: %v", err)
	}
	for _, id := range []byte{6, 8} {
		if _, ok := rt.box.Inbound().Get(tagFor(id)); ok {
			t.Errorf("credentialless listener %d still running", id)
		}
	}
	if _, ok := rt.box.Inbound().Get(tagFor(1)); !ok {
		t.Fatal("lost the hot-updatable VLESS listener")
	}
	if _, err := rt.Apply(cfg, target, now); err != nil {
		t.Fatalf("restore mixed snapshot: %v", err)
	}
	for _, in := range cfg.Inbounds {
		if _, ok := rt.box.Inbound().Get(in.Tag); !ok {
			t.Errorf("missing %s listener after reauthorization", in.Protocol)
		}
	}
}

func bytes16(b byte) [16]byte {
	var out [16]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func TestMixedListenerUserUpdate(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	target := netip.MustParseAddrPort("127.0.0.1:18082")
	cfg := tcpServerConfig(t, "naive", freePort(t), cert, key)
	fixed := tcpServerConfig(t, "trojan", freePort(t), cert, key)
	id := bytes16(13)
	endpoint := hex.EncodeToString(id[:])
	fixed.Inbounds[0].EndpointID, fixed.Inbounds[0].Tag = id, "singbox-"+endpoint
	fixed.Users[0].Endpoints = map[string]struct{}{endpoint: {}}
	fixed.Users[0].Key = "fixed"
	cfg.Inbounds = append(cfg.Inbounds, fixed.Inbounds[0])
	cfg.Users = append(cfg.Users, fixed.Users[0])
	now := time.Now()
	rt, err := New(cfg, target, now)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	original := rt.box
	next := copyConfig(cfg)
	next.Users[0].Material = rotatedMaterial("naive")
	if _, err := rt.Apply(next, target, now); err != nil || rt.box != original {
		t.Fatalf("naive change rebuilt a mixed listener set: %v", err)
	}
	replaced := copyConfig(next)
	replaced.Users[1].Material = rotatedMaterial("trojan")
	if _, err := rt.Apply(replaced, target, now); err != nil || rt.box == original {
		t.Fatalf("static credentials were not replaced: %v", err)
	}
	// A new lease can bring a previously omitted future credential into scope.
	future := copyConfig(replaced)
	future.Users[1].From = cfg.Until.Add(time.Minute)
	future.Users[1].Until = cfg.Until.Add(time.Hour)
	if _, err := rt.Apply(future, target, now); err != nil {
		t.Fatal(err)
	}
	before := rt.box
	extended := copyConfig(future)
	extended.Until = cfg.Until.Add(time.Hour)
	if _, err := rt.Apply(extended, target, now); err != nil || rt.box == before {
		t.Fatalf("future static credential was not installed: %v", err)
	}
}

func TestTUICUDPOverStream(t *testing.T) {
	dir := t.TempDir()
	cert, fingerprint := quicCertificate(t, dir)
	port := quicFreeUDPPort(t)
	material := quicMaterial("tuic")
	plan := quicPlan("tuic", port, fingerprint, material)
	plan.Inbounds[0].Singbox.ZeroRttHandshake = true
	cfg := quicParse(t, plan, dir, netip.MustParseAddrPort("127.0.0.1:18082"))
	raw, err := (tuicHandler{}).BuildInbound(cfg.Inbounds[0], cfg.Users)
	if err != nil || raw["zero_rtt_handshake"] != true {
		t.Fatal("TUIC handshake flag missing", err)
	}
	// Restrict both the test-only direct route and the target to loopback.
	tracker := NewTracker()
	startTLSProtocolBox(t, rawOptions{
		Inbounds:  []map[string]any{raw},
		Outbounds: []map[string]any{{"type": "direct", "tag": "local", "inet4_bind_address": "127.0.0.1"}},
		Route:     map[string]any{"final": "local"},
	}, tracker)
	uuid, password, _ := strings.Cut(string(material), "\n")
	client := startTLSProtocolBox(t, rawOptions{
		Outbounds: []map[string]any{{
			"type": "tuic", "tag": "client", "server": "127.0.0.1", "server_port": port,
			"uuid": uuid, "password": password, "zero_rtt_handshake": true, "udp_over_stream": true,
			"tls": map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": cert, "alpn": []string{"h3"}},
		}},
		Route: map[string]any{"final": "client"},
	}, nil)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := client.Outbound().Default().DialContext(ctx, "udp", M.SocksaddrFromNet(udp.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := udp.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, source, err := udp.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "datagram" {
		t.Fatal("upstream datagram", err)
	}
	if _, err = udp.WriteToUDP(buf[:n], source); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil || string(buf[:n]) != "datagram" {
		t.Fatal("downstream datagram", err)
	}
	waitForTracker(t, &Runtime{tracker: tracker}, cfg.Users[0].Key)
}

func TestKernelTLSActivation(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	port, stop := startEcho(t)
	defer stop()
	cfg := tcpServerConfig(t, "trojan", freePort(t), cert, key)
	cfg.Inbounds[0].Options = InboundOptions{KernelTx: true, KernelRx: true}
	rt, err := New(cfg, netipAddrPortFromPort(port), time.Now())
	if !kernelTLSAvailable(true) {
		if err == nil {
			rt.Close()
			t.Fatal("accepted kTLS RX/TX without build and kernel support")
		}
		t.Log("verified rejection on a host without kTLS RX/TX")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	client := startProtocolClient(t, freePort(t), tcpClientOutbound(t, "trojan", cfg.Inbounds[0].Port, cert, cfg.Users[0].Material), outboundRegistrar("trojan"))
	if err := echoThroughTLSBox(t, client, port, "kernel-tls"); err != nil {
		t.Fatal(err)
	}
	waitEchoStats(t, rt, cfg.Users[0].Key, "kernel-tls")
}
