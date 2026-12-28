package singbox

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/mieru"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vmess"
	singjson "github.com/sagernet/sing/common/json"
	"golang.org/x/net/http2"
)

func startProtocolClient(t *testing.T, socksPort uint16, outboundConfig map[string]any, register func(*outbound.Registry)) *box.Box {
	t.Helper()
	tag, _ := outboundConfig["tag"].(string)
	raw := map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": socksPort,
		}},
		"outbounds": []any{outboundConfig},
		"route":     map[string]any{"final": tag},
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	in := inbound.NewRegistry()
	socks.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	register(out)
	ctx = testBoxContext(ctx, in, out)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, encoded)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = instance.Close()
		cancel()
	})
	return instance
}

func tcpClientOutbound(t *testing.T, protocol string, port uint16, certPath string, material []byte) map[string]any {
	t.Helper()
	out := map[string]any{
		"type": protocol, "tag": protocol + "-out", "server": "127.0.0.1", "server_port": port,
	}
	switch protocol {
	case "vmess":
		out["uuid"] = string(material)
		out["security"] = "auto"
	case "trojan", "anytls":
		out["password"] = string(material)
	case "shadowsocks":
		serverKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x50}, 16))
		out["method"] = "2022-blake3-aes-128-gcm"
		out["password"] = serverKey + ":" + base64.StdEncoding.EncodeToString(material)
	case "naive", "mieru":
		username, password, ok := splitUserPassword(material)
		if !ok {
			t.Fatal("invalid client material")
		}
		out["username"] = username
		out["password"] = password
		if protocol == "mieru" {
			out["transport"] = "TCP"
		}
	}
	if protocol == "trojan" || protocol == "anytls" || protocol == "naive" {
		out["tls"] = map[string]any{"enabled": true, "server_name": "localhost", "certificate_path": certPath}
	}
	return out
}

func tcpServerConfig(t *testing.T, protocol string, port uint16, certPath, keyPath string) *Config {
	t.Helper()
	options := InboundOptions{}
	material := []byte(nil)
	switch protocol {
	case "vmess":
		material = []byte("11111111-1111-4111-8111-111111111111")
	case "trojan", "anytls":
		material = []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x51}, 32)))
	case "shadowsocks":
		options.Method = "2022-blake3-aes-128-gcm"
		options.ServerPassword = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x50}, 16))
		material = bytes.Repeat([]byte{0x52}, 16)
	case "naive":
		material = []byte("u0123456789abcdef\n" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x53}, 32)))
	case "mieru":
		material = []byte("u0123456789abcdef\n" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x54}, 32)))
		options.MieruTransport = "TCP"
	}
	security := "none"
	transport := "tcp"
	if protocol == "trojan" || protocol == "anytls" || protocol == "naive" {
		security = "tls"
	}
	if protocol == "shadowsocks" || protocol == "mieru" {
		security = "native"
	}
	var endpointID, realm, principal, credential [16]byte
	endpointID[0], realm[0], principal[0], credential[0] = 1, 2, 3, 4
	now := time.Now()
	inbound := Inbound{
		EndpointID: endpointID, RealmID: realm, Tag: "singbox-" + hex.EncodeToString(endpointID[:]), Port: port,
		Protocol: protocol, Transport: transport, Security: security, CertPath: certPath, KeyPath: keyPath, Options: options,
	}
	return &Config{Inbounds: []Inbound{inbound}, Users: []User{{
		Key: hex.EncodeToString(principal[:]) + ":1", Principal: principal, Credential: credential,
		Generation: 1, Protocol: protocol, Material: material,
		Endpoints: map[string]struct{}{hex.EncodeToString(endpointID[:]): {}},
		From:      now.Add(-time.Minute), Until: now.Add(time.Hour),
	}}, Revoked: map[string]uint64{}, Until: now.Add(time.Hour)}
}

func TestTCPProtocolsRealConnections(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := makeCert(t, dir)
	for _, protocol := range []string{"vmess", "trojan", "shadowsocks", "anytls", "mieru"} {
		t.Run(protocol, func(t *testing.T) {
			if raceInstrumented && protocol == "anytls" {
				t.Skip("upstream AnyTLS client has a known session-close data race; server path is covered without -race")
			}
			targetPort, stop := startEcho(t)
			defer stop()
			serverPort := freePort(t)
			cfg := tcpServerConfig(t, protocol, serverPort, certPath, keyPath)
			server, err := New(cfg, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort)), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			clientPort := freePort(t)
			client := startProtocolClient(t, clientPort, tcpClientOutbound(t, protocol, serverPort, certPath, cfg.Users[0].Material), outboundRegistrar(protocol))
			conn, err := socksDial(clientPort, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := echoRoundTrip(conn, protocol+"-ok"); err != nil {
				t.Fatalf("%s connection: %v", protocol, err)
			}
			stats := server.Stats(cfg.Users[0].Key)
			if stats.Active == 0 || (stats.Up == 0 && stats.Down == 0) {
				t.Fatalf("%s stats = %+v", protocol, stats)
			}
			_ = client
		})
	}
}

func outboundRegistrar(protocol string) func(*outbound.Registry) {
	return func(registry *outbound.Registry) {
		switch protocol {
		case "vmess":
			vmess.RegisterOutbound(registry)
		case "trojan":
			trojan.RegisterOutbound(registry)
		case "shadowsocks":
			shadowsocks.RegisterOutbound(registry)
		case "anytls":
			anytls.RegisterOutbound(registry)
		case "mieru":
			mieru.RegisterOutbound(registry)
		}
	}
}

func TestTCPProtocolMaterialValidation(t *testing.T) {
	password := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32))
	for _, protocol := range []string{"vmess", "trojan", "shadowsocks", "anytls", "naive", "mieru"} {
		t.Run(protocol, func(t *testing.T) {
			in := Inbound{Protocol: protocol, Options: InboundOptions{Method: "2022-blake3-aes-128-gcm", ServerPassword: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x45}, 16))}}
			var raw []byte
			switch protocol {
			case "vmess":
				raw = []byte("11111111-1111-4111-8111-111111111111")
			case "trojan", "anytls":
				raw = []byte(password)
			case "shadowsocks":
				raw = bytes.Repeat([]byte{0x46}, 16)
			case "naive", "mieru":
				raw = []byte("u0123456789abcdef\n" + password)
			}
			handler, ok := ProtocolHandlerFor(protocol)
			if !ok {
				t.Fatal("protocol not registered")
			}
			if _, err := handler.ValidateMaterial(in, raw); err != nil {
				t.Fatalf("valid material rejected: %v", err)
			}
			switch protocol {
			case "vmess", "trojan", "anytls", "naive", "mieru":
				raw = raw[:len(raw)-1]
			case "shadowsocks":
				raw = append(raw, 0x01)
			}
			if _, err := handler.ValidateMaterial(in, raw); err == nil {
				t.Fatal("invalid material accepted")
			}
		})
	}
}

func TestNaiveRealConnection(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := makeCert(t, dir)
	targetPort, stop := startEcho(t)
	defer stop()
	serverPort := freePort(t)
	cfg := tcpServerConfig(t, "naive", serverPort, certPath, keyPath)
	server, err := New(cfg, netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort)), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	pemCert, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemCert) {
		t.Fatal("bad test certificate")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "localhost", RootCAs: roots}
	transport := &http2.Transport{
		TLSClientConfig: tlsConfig,
		DialTLSContext: func(ctx context.Context, _, _ string, cfg *tls.Config) (net.Conn, error) {
			var dialer net.Dialer
			return (&tls.Dialer{NetDialer: &dialer, Config: cfg}).DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", serverPort))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	reader, writer := io.Pipe()
	destination := fmt.Sprintf("127.0.0.1:%d", targetPort)
	target, err := url.Parse("https://" + destination + "/")
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{
		Method: "CONNECT", URL: target, Host: destination, Body: reader,
		Header: http.Header{
			"Padding":             []string{"1"},
			"Proxy-Authorization": []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("u0123456789abcdef:"+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x53}, 32))))},
		},
	}
	result := make(chan *http.Response, 1)
	errs := make(chan error, 1)
	go func() {
		response, err := client.Do(req)
		if err != nil {
			errs <- err
			return
		}
		result <- response
	}()
	select {
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("naive CONNECT timed out")
	case response := <-result:
		if response.StatusCode != http.StatusOK {
			t.Fatalf("naive status = %d", response.StatusCode)
		}
		payload := []byte("naive-ok")
		padded := make([]byte, 3+len(payload)+8)
		binary.BigEndian.PutUint16(padded[:2], uint16(len(payload)))
		padded[2] = 8
		copy(padded[3:], payload)
		if _, err := writer.Write(padded); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len("naive-ok"))
		header := make([]byte, 3)
		if _, err := io.ReadFull(response.Body, header); err != nil {
			t.Fatal(err)
		}
		if int(binary.BigEndian.Uint16(header[:2])) != len(buf) {
			t.Fatalf("naive response header = %x", header)
		}
		if _, err := io.ReadFull(response.Body, buf); err != nil || string(buf) != "naive-ok" {
			t.Fatalf("naive echo = %q, %v", buf, err)
		}
		if header[2] > 0 {
			if _, err := io.CopyN(io.Discard, response.Body, int64(header[2])); err != nil {
				t.Fatal(err)
			}
		}
		_ = writer.Close()
		_ = response.Body.Close()
	}

	badReader, badWriter := io.Pipe()
	badReq := &http.Request{
		Method: "CONNECT", URL: target, Host: destination, Body: badReader,
		Header: http.Header{
			"Padding":             []string{"1"},
			"Proxy-Authorization": []string{"Basic " + base64.StdEncoding.EncodeToString([]byte("u0123456789abcdef:wrong"))},
		},
	}
	badResponse, err := client.Do(badReq)
	if err != nil || badResponse.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("naive wrong password response = %v, %v", badResponse, err)
	}
	_ = badResponse.Body.Close()
	_ = badWriter.Close()
	// The HTTP/2 client can read the echo while Flush is still returning
	// on the server. The tracker counts bytes only after a successful Write.
	for deadline := time.Now().Add(time.Second); ; {
		stats := server.Stats(cfg.Users[0].Key)
		if stats.Up == 8 && stats.Down == 8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("naive stats = %+v", stats)
		}
		time.Sleep(time.Millisecond)
	}
}

func alternativeMaterial(protocol string) []byte {
	switch protocol {
	case "vmess":
		return []byte("22222222-2222-4222-8222-222222222222")
	case "trojan", "anytls":
		return []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x61}, 32)))
	case "shadowsocks":
		return bytes.Repeat([]byte{0x63}, 16)
	case "naive", "mieru":
		return []byte("u0123456789abcdea\n" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x62}, 32)))
	default:
		panic("unknown protocol")
	}
}

func rotatedMaterial(protocol string) []byte {
	switch protocol {
	case "vmess":
		return []byte("33333333-3333-4333-8333-333333333333")
	case "trojan", "anytls":
		return []byte(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x71}, 32)))
	case "shadowsocks":
		return bytes.Repeat([]byte{0x73}, 16)
	case "naive", "mieru":
		return []byte("u0123456789abcdeb\n" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x72}, 32)))
	default:
		panic("unknown protocol")
	}
}

func userFor(protocol string, template User, principal, credential, generation uint64, material []byte) User {
	user := template
	user.Principal = [16]byte{}
	user.Credential = [16]byte{}
	user.Principal[0], user.Credential[0] = byte(principal), byte(credential)
	user.Generation = generation
	user.Key = hex.EncodeToString(user.Principal[:]) + ":" + strconv.FormatUint(generation, 10)
	user.Protocol = protocol
	user.Material = append([]byte(nil), material...)
	return user
}

func copyConfig(cfg *Config) *Config {
	out := *cfg
	out.Inbounds = append([]Inbound(nil), cfg.Inbounds...)
	out.Users = append([]User(nil), cfg.Users...)
	out.Revoked = map[string]uint64{}
	for key, value := range cfg.Revoked {
		out.Revoked[key] = value
	}
	return &out
}

func TestTCPProtocolWrongCredentials(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := makeCert(t, dir)
	for _, protocol := range []string{"vmess", "trojan", "shadowsocks", "anytls", "mieru"} {
		t.Run(protocol, func(t *testing.T) {
			if raceInstrumented && protocol == "anytls" {
				t.Skip("upstream AnyTLS client has a known session-close data race; server path is covered without -race")
			}
			targetPort, stop := startEcho(t)
			defer stop()
			serverPort := freePort(t)
			target := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort))
			cfg := tcpServerConfig(t, protocol, serverPort, certPath, keyPath)
			server, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			clientPort := freePort(t)
			_ = startProtocolClient(t, clientPort,
				tcpClientOutbound(t, protocol, serverPort, certPath, alternativeMaterial(protocol)),
				outboundRegistrar(protocol))
			conn, err := socksDial(clientPort, targetPort)
			if err == nil {
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_, _ = conn.Write([]byte("denied"))
				buf := make([]byte, 6)
				if _, err = io.ReadFull(conn, buf); err == nil {
					t.Fatalf("%s accepted wrong credential", protocol)
				}
				_ = conn.Close()
			}
			if stats := server.Stats(cfg.Users[0].Key); stats.Active != 0 {
				t.Fatalf("%s active stats after denial = %+v", protocol, stats)
			}
		})
	}
}

func TestTCPProtocolUserHotUpdateAndRotation(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, _ := makeCert(t, dir)
	for _, protocol := range []string{"vmess", "trojan", "shadowsocks", "anytls", "mieru"} {
		t.Run(protocol, func(t *testing.T) {
			if raceInstrumented && protocol == "anytls" {
				t.Skip("upstream AnyTLS client has a known session-close data race; server path is covered without -race")
			}
			targetPort, stop := startEcho(t)
			defer stop()
			serverPort := freePort(t)
			target := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", targetPort))
			cfg := tcpServerConfig(t, protocol, serverPort, certPath, keyPath)
			server, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			client1Port := freePort(t)
			_ = startProtocolClient(t, client1Port,
				tcpClientOutbound(t, protocol, serverPort, certPath, cfg.Users[0].Material),
				outboundRegistrar(protocol))
			existing, err := socksDial(client1Port, targetPort)
			if err != nil {
				t.Fatal(err)
			}
			defer existing.Close()
			if err := echoRoundTrip(existing, protocol+"-before"); err != nil {
				t.Fatal(err)
			}

			second := userFor(protocol, cfg.Users[0], 0x21, 0x41, 1, alternativeMaterial(protocol))
			cfg2 := copyConfig(cfg)
			cfg2.Users = append(cfg2.Users, second)
			if _, err := server.Apply(cfg2, target, time.Now()); err != nil {
				t.Fatal(err)
			}
			client2Port := freePort(t)
			_ = startProtocolClient(t, client2Port,
				tcpClientOutbound(t, protocol, serverPort, certPath, second.Material),
				outboundRegistrar(protocol))
			conn2, err := socksDial(client2Port, targetPort)
			if err != nil {
				t.Fatalf("%s newly added user: %v", protocol, err)
			}
			if err := echoRoundTrip(conn2, protocol+"-added"); err != nil {
				t.Fatalf("%s newly added user: %v", protocol, err)
			}
			_ = conn2.Close()

			replacement := userFor(protocol, cfg.Users[0], 0x03, 0x43, 2, rotatedMaterial(protocol))
			cfg3 := copyConfig(cfg2)
			cfg3.Users[0] = replacement
			changes, err := server.Apply(cfg3, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(changes) == 0 {
				t.Fatalf("%s rotation returned no connection evidence", protocol)
			}
			_ = existing.SetDeadline(time.Now().Add(1500 * time.Millisecond))
			if _, err := existing.Write([]byte("closed")); err == nil {
				buf := make([]byte, 6)
				if _, readErr := io.ReadFull(existing, buf); readErr == nil {
					t.Fatalf("%s old generation connection survived", protocol)
				}
			}

			client3Port := freePort(t)
			_ = startProtocolClient(t, client3Port,
				tcpClientOutbound(t, protocol, serverPort, certPath, replacement.Material),
				outboundRegistrar(protocol))
			conn3, err := socksDial(client3Port, targetPort)
			if err != nil {
				t.Fatalf("%s rotated user: %v", protocol, err)
			}
			defer conn3.Close()
			if err := echoRoundTrip(conn3, protocol+"-rotated"); err != nil {
				t.Fatalf("%s rotated user: %v", protocol, err)
			}
		})
	}
}
