package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/tuic"
	singjson "github.com/sagernet/sing/common/json"
)

func quicFreeTCPPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	return port
}

func quicFreeUDPPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.LocalAddr().(*net.UDPAddr).Port)
	_ = l.Close()
	return port
}

func quicEcho(t *testing.T) (uint16, func()) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port), func() { _ = l.Close() }
}

func quicCertificate(t *testing.T, dir string) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certs := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certs, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certs, 0700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	name := hex.EncodeToString(digest[:])
	certPath := filepath.Join(certs, name+".crt")
	keyPath := filepath.Join(certs, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, digest[:]
}

func quicMaterial(protocol string) []byte {
	key := []byte("01234567890123456789012345678901")
	switch protocol {
	case "hysteria", "hysteria2":
		return []byte(base64.RawURLEncoding.EncodeToString(key))
	case "tuic":
		uuid := "11111111-1111-4111-8111-111111111111"
		return []byte(uuid + "\n" + base64.RawURLEncoding.EncodeToString(key))
	default:
		panic(protocol)
	}
}

func quicPlan(protocol string, port uint16, fingerprint, material []byte) *artifact.ProxyPlan {
	machine := []byte("0123456789abcdef")
	endpoint := []byte("endpoint01234567")
	realm := []byte("realm01234567890")
	principal := []byte("principal0123456")
	credential := []byte("credential012345")
	entitlement := []byte("entitlement01234")
	options := &artifact.SingBoxOptions{}
	switch protocol {
	case "hysteria":
		options.UpMbps, options.DownMbps = 10, 10
	case "hysteria2":
		options.Obfs, options.ObfsPassword = "salamander", "test-obfs-password"
	case "tuic":
		options.CongestionControl = "bbr"
	}
	in := &artifact.Inbound{
		EndpointId: endpoint, RealmId: realm, Protocol: protocol, LinkTransport: "quic",
		SecurityMode: "tls", Udp: true, RequireDisconnect: true, RequireAccounting: true,
		Listener:             &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: uint32(port), Transport: artifact.Listener_UDP},
		SealedCertificateRef: fingerprint, Singbox: options,
	}
	binding := &access.Binding{
		PrincipalId: principal, CredentialId: credential, Generation: 1, EntitlementId: entitlement,
		RealmId: realm, EndpointIds: [][]byte{endpoint}, ValidFromMs: time.Now().Add(-time.Minute).UnixMilli(),
		ValidUntilMs: time.Now().Add(time.Hour).UnixMilli(),
		Identity:     &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: protocol, SealedMaterial: material}},
	}
	return &artifact.ProxyPlan{Inbounds: []*artifact.Inbound{in}, Access: &access.AccessBundle{
		AssignmentId: machine, Revision: 1, FullSnapshot: true, ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(),
		Grants: []*access.Grant{testGrant(entitlement)}, Upsert: []*access.Binding{binding},
	}}
}

func quicParse(t *testing.T, plan *artifact.ProxyPlan, dir string, target netip.AddrPort) *Config {
	t.Helper()
	now := time.Now()
	cfg, err := ParseConfig(plan, []byte("0123456789abcdef"), 1, now.Add(time.Hour).UnixMilli(),
		now.Add(time.Hour), dir, target, now)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func quicClientConfig(protocol string, socksPort, serverPort uint16, material []byte, certPath string) ([]byte, error) {
	outbound := map[string]any{
		"tag": "proxy-out", "server": "127.0.0.1", "server_port": serverPort,
		"tls": map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath,
			"alpn": []string{"h3"}},
	}
	switch protocol {
	case "hysteria":
		outbound["type"] = "hysteria"
		outbound["auth_str"] = string(material)
		outbound["up_mbps"], outbound["down_mbps"] = 10, 10
	case "hysteria2":
		outbound["type"] = "hysteria2"
		outbound["password"] = string(material)
		outbound["obfs"] = map[string]any{"type": "salamander", "password": "test-obfs-password"}
	case "tuic":
		parts := bytesSplitN(material, '\n', 2)
		outbound["type"] = "tuic"
		outbound["uuid"], outbound["password"] = string(parts[0]), string(parts[1])
		outbound["congestion_control"] = "bbr"
	default:
		return nil, fmt.Errorf("unknown protocol")
	}
	return json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"inbounds":  []any{map[string]any{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort}},
		"outbounds": []any{outbound, map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "proxy-out"},
	})
}

func bytesSplitN(data []byte, sep byte, count int) [][]byte {
	out := make([][]byte, 0, count)
	for len(out) < count-1 {
		i := -1
		for j, c := range data {
			if c == sep {
				i = j
				break
			}
		}
		if i < 0 {
			break
		}
		out = append(out, data[:i])
		data = data[i+1:]
	}
	return append(out, data)
}

func quicStartClient(t *testing.T, protocol string, socksPort, serverPort uint16, material []byte, certPath string) (*box.Box, context.CancelFunc, error) {
	t.Helper()
	raw, err := quicClientConfig(protocol, socksPort, serverPort, material, certPath)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	in := inbound.NewRegistry()
	socks.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	hysteria.RegisterOutbound(out)
	hysteria2.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	ctx = testBoxContext(ctx, in, out)
	parsed, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: parsed})
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return nil, nil, err
	}
	return instance, cancel, nil
}

func quicSocksDial(proxyPort, targetPort uint16) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks greeting: %v", err)
	}
	request := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}
	if _, err := conn.Write(request); err != nil {
		_ = conn.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil || head[1] != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks connect: %v (%v)", head, err)
	}
	switch head[3] {
	case 1:
		var skip [6]byte
		_, err = io.ReadFull(conn, skip[:])
	case 4:
		var skip [18]byte
		_, err = io.ReadFull(conn, skip[:])
	case 3:
		var size [1]byte
		if _, err = io.ReadFull(conn, size[:]); err == nil {
			skip := make([]byte, int(size[0])+2)
			_, err = io.ReadFull(conn, skip)
		}
	default:
		err = fmt.Errorf("unexpected address type %d", head[3])
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	return conn, nil
}

func quicEchoRoundTrip(conn net.Conn, message string) error {
	if _, err := io.WriteString(conn, message); err != nil {
		return err
	}
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != message {
		return fmt.Errorf("echo mismatch: %q", got)
	}
	return nil
}

func TestQUICProtocolsRealConnections(t *testing.T) {
	for _, protocol := range []string{"hysteria", "hysteria2", "tuic"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			certPath, fingerprint := quicCertificate(t, dir)
			targetPort, stopEcho := quicEcho(t)
			defer stopEcho()
			serverPort := quicFreeUDPPort(t)
			material := quicMaterial(protocol)
			plan := quicPlan(protocol, serverPort, fingerprint, material)
			if protocol == "hysteria2" {
				// The fallback and authenticated requests share a single service.
				plan.Inbounds[0].Singbox.MasqueradeType = "string"
				plan.Inbounds[0].Singbox.MasqueradeContent = "public"
			}
			target := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort))
			cfg := quicParse(t, plan, dir, target)
			runtime, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			socksPort := quicFreeTCPPort(t)
			client, cancel, err := quicStartClient(t, protocol, socksPort, serverPort, material, certPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close(); cancel() }()
			conn, err := quicSocksDial(socksPort, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			if err := quicEchoRoundTrip(conn, protocol+"-ok"); err != nil {
				_ = conn.Close()
				t.Fatal(err)
			}
			waitForTracker(t, runtime, cfg.Users[0].Key)
			_ = conn.Close()

			wrong := append([]byte(nil), material...)
			wrong[len(wrong)-1] ^= 1
			wrongSocks := quicFreeTCPPort(t)
			wrongClient, wrongCancel, err := quicStartClient(t, protocol, wrongSocks, serverPort, wrong, certPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = wrongClient.Close(); wrongCancel() }()
			badConn, badErr := quicSocksDial(wrongSocks, targetPort)
			if badErr == nil {
				badErr = quicEchoRoundTrip(badConn, "must-fail")
				_ = badConn.Close()
			}
			if badErr == nil {
				t.Fatal("wrong credentials were accepted")
			}
		})
	}
}

func waitForTracker(t *testing.T, runtime *Runtime, key string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		stats := runtime.Stats(key)
		if stats.Up > 0 && stats.Down > 0 && runtime.ActiveConnections() > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("tracker did not observe %s: %+v", key, runtime.Stats(key))
}

func TestQUICHysteria2AndTUICUserReplacementRevocation(t *testing.T) {
	for _, protocol := range []string{"hysteria2", "tuic"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			certPath, fingerprint := quicCertificate(t, dir)
			targetPort, stopEcho := quicEcho(t)
			defer stopEcho()
			serverPort := quicFreeUDPPort(t)
			material1 := quicMaterial(protocol)
			target := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort))
			plan := quicPlan(protocol, serverPort, fingerprint, material1)
			cfg := quicParse(t, plan, dir, target)
			runtime, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			socks1 := quicFreeTCPPort(t)
			client1, cancel1, err := quicStartClient(t, protocol, socks1, serverPort, material1, certPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client1.Close(); cancel1() }()
			conn, err := quicSocksDial(socks1, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := quicEchoRoundTrip(conn, "before"); err != nil {
				t.Fatal(err)
			}

			material2 := quicMaterial(protocol)
			if protocol == "hysteria2" {
				material2 = []byte(base64.RawURLEncoding.EncodeToString([]byte("second-secret-key-0123456789abcd")))
			} else {
				material2 = []byte("22222222-2222-4222-8222-222222222222\n" +
					base64.RawURLEncoding.EncodeToString([]byte("second-secret-key-0123456789abcd")))
			}
			plan2 := quicPlan(protocol, serverPort, fingerprint, material2)
			cfg2 := quicParse(t, plan2, dir, target)
			if _, err := runtime.Apply(cfg2, target, time.Now()); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("old user connection remained open after removal")
			}
			oldDial, oldErr := quicSocksDial(socks1, targetPort)
			if oldErr == nil {
				oldErr = quicEchoRoundTrip(oldDial, "old")
				_ = oldDial.Close()
			}
			if oldErr == nil {
				t.Fatal("removed credential was accepted")
			}

			socks2 := quicFreeTCPPort(t)
			client2, cancel2, err := quicStartClient(t, protocol, socks2, serverPort, material2, certPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client2.Close(); cancel2() }()
			conn2, err := quicSocksDial(socks2, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn2.Close()
			if err := quicEchoRoundTrip(conn2, "after"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestQUICMaterialAndInboundValidation(t *testing.T) {
	for _, protocol := range []string{"hysteria", "hysteria2", "tuic"} {
		handler, ok := ProtocolHandlerFor(protocol)
		if !ok {
			t.Fatalf("missing handler for %s", protocol)
		}
		if handler.ListenerTransport() != artifact.Listener_UDP {
			t.Fatalf("%s listener transport is not UDP", protocol)
		}
		in := quicPlan(protocol, 443, make([]byte, 32), quicMaterial(protocol)).Inbounds[0]
		if err := handler.ValidateInbound(in); err != nil {
			t.Fatalf("%s rejected valid inbound: %v", protocol, err)
		}
		in.Udp = false
		if err := handler.ValidateInbound(in); err == nil {
			t.Fatalf("%s accepted non-UDP payload declaration", protocol)
		}
	}
	hysteriaBase := quicPlan("hysteria", 443, make([]byte, 32), quicMaterial("hysteria")).Inbounds[0]
	hysteriaBase.Singbox.UpMbps = 0
	if err := (hysteriaHandler{}).ValidateInbound(hysteriaBase); err == nil {
		t.Fatal("hysteria accepted missing bandwidth")
	}
	hysteria2Base := quicPlan("hysteria2", 443, make([]byte, 32), quicMaterial("hysteria2")).Inbounds[0]
	hysteria2Base.Singbox.Obfs = "unknown"
	if err := (hysteria2Handler{}).ValidateInbound(hysteria2Base); err == nil {
		t.Fatal("hysteria2 accepted unknown obfs")
	}
	tuicBase := quicPlan("tuic", 443, make([]byte, 32), quicMaterial("tuic")).Inbounds[0]
	tuicBase.Singbox.CongestionControl = "invalid"
	if err := (tuicHandler{}).ValidateInbound(tuicBase); err == nil {
		t.Fatal("tuic accepted unknown congestion control")
	}
	if _, err := (hysteriaHandler{}).ValidateMaterial(Inbound{}, []byte("short")); err == nil {
		t.Fatal("short hysteria credential accepted")
	}
	if _, err := (hysteria2Handler{}).ValidateMaterial(Inbound{}, []byte("not-a-secret")); err == nil {
		t.Fatal("invalid hysteria2 credential accepted")
	}
	if _, err := (tuicHandler{}).ValidateMaterial(Inbound{}, []byte("bad")); err == nil {
		t.Fatal("invalid tuic credential accepted")
	}
	if err := (hysteriaHandler{}).UpdateUsers(nil, Inbound{}, nil); !errors.Is(err, ErrHysteriaRebuildRequired) {
		t.Fatalf("hysteria rebuild boundary changed: %v", err)
	}
}
