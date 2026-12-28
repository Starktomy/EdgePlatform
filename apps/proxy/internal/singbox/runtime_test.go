package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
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
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/vless"
	singjson "github.com/sagernet/sing/common/json"
)

func freePort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	return port
}

func startEcho(t *testing.T) (uint16, func()) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return uint16(l.Addr().(*net.TCPAddr).Port), func() { _ = l.Close() }
}

func makeCert(t *testing.T, dir string) (string, string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	certDir := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	name := hex.EncodeToString(digest[:])
	certPath, keyPath := filepath.Join(certDir, name+".crt"), filepath.Join(certDir, name+".key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := []struct {
		path string
		data []byte
	}{
		{certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		{keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
	}
	for _, file := range files {
		if err := os.WriteFile(file.path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, digest[:]
}

func startClient(t *testing.T, socksPort, serverPort uint16, user, certPath string, tlsOn bool) (*box.Box, context.CancelFunc) {
	t.Helper()
	raw := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"vless","tag":"vless-out","server":"127.0.0.1","server_port":%d,"uuid":%q`, socksPort, serverPort, user)
	if tlsOn {
		raw += fmt.Sprintf(`,"tls":{"enabled":true,"server_name":"localhost","certificate_path":%q}`, certPath)
	}
	raw += `}],"route":{"final":"vless-out"}}`
	ctx, cancel := context.WithCancel(context.Background())
	in := inbound.NewRegistry()
	socks.RegisterInbound(in)
	out := outbound.NewRegistry()
	vless.RegisterOutbound(out)
	direct.RegisterOutbound(out)
	ctx = testBoxContext(ctx, in, out)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(raw))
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
	return instance, cancel
}

func socksDial(proxyPort, targetPort uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks greeting: %v (%v)", reply, err)
	}
	req := []byte{5, 1, 0, 1, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks connect: %v (%v)", head, err)
	}
	_, _ = io.CopyN(io.Discard, c, 6)
	return c, nil
}

func echoRoundTrip(c net.Conn, text string) error {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(text)); err != nil {
		return err
	}
	buf := make([]byte, len(text))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if string(buf) != text {
		return fmt.Errorf("echo = %q", buf)
	}
	return nil
}

func testConfig(t *testing.T, dir string, port uint16, tlsOn bool) (*Config, []byte, string) {
	t.Helper()
	now := time.Now()
	principal := [16]byte{1}
	credential := [16]byte{2}
	endpoint := [16]byte{3}
	_, _, fingerprint := makeCert(t, dir)
	inbound := Inbound{EndpointID: endpoint, Tag: "singbox-" + hex.EncodeToString(endpoint[:]), Port: port,
		Protocol: "vless", Transport: "tcp", Security: "none", RealmID: [16]byte{4}}
	certPath := ""
	if tlsOn {
		inbound.Security = "tls"
		certPath = filepath.Join(dir, "certs", hex.EncodeToString(fingerprint)+".crt")
		inbound.CertPath = certPath
		inbound.KeyPath = filepath.Join(dir, "certs", hex.EncodeToString(fingerprint)+".key")
	}
	key := hex.EncodeToString(principal[:]) + ":1"
	user := User{Key: key, Principal: principal, Credential: credential, Generation: 1,
		Protocol: "vless", Material: []byte("11111111-1111-4111-8111-111111111111"), Endpoints: map[string]struct{}{hex.EncodeToString(endpoint[:]): {}},
		From: now.Add(-time.Minute), Until: now.Add(time.Hour)}
	return &Config{Inbounds: []Inbound{inbound}, Users: []User{user}, Revoked: map[string]uint64{}, Until: now.Add(time.Hour)}, fingerprint, key
}

// Receiving an echo on the client need not wait for the server's Write
// to return. The tracker accounts for the successfully written bytes.
func waitEchoStats(t *testing.T, server *Runtime, key string, payload string) UserStats {
	t.Helper()
	size := uint64(len(payload))
	for deadline := time.Now().Add(time.Second); ; {
		stats := server.Stats(key)
		if stats.Up == size && stats.Down == size {
			return stats
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d bytes each way, got %+v", size, stats)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRuntimeVLESSHotUpdateAndRestart(t *testing.T) {
	dir := t.TempDir()
	targetPort, stop := startEcho(t)
	defer stop()
	target := netipAddrPortFromPort(targetPort)
	serverPort := freePort(t)
	cfg, _, key := testConfig(t, dir, serverPort, false)
	runtime, err := New(cfg, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()

	clientPort := freePort(t)
	client, cancel := startClient(t, clientPort, serverPort, string(cfg.Users[0].Material), "", false)
	defer func() { _ = client.Close(); cancel() }()
	conn, err := socksDial(clientPort, targetPort)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(conn, "vless-plain"); err != nil {
		t.Fatal(err)
	}
	if stats := waitEchoStats(t, runtime, key, "vless-plain"); stats.Active != 1 {
		t.Fatalf("stats = %+v", stats)
	}

	second := cfg.Users[0]
	second.Principal = [16]byte{5}
	second.Credential = [16]byte{6}
	second.Material = []byte("22222222-2222-4222-8222-222222222222")
	second.Key = hex.EncodeToString(second.Principal[:]) + ":1"
	updated := *cfg
	updated.Users = []User{cfg.Users[0], second}
	if _, err := runtime.Apply(&updated, target, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := echoRoundTrip(conn, "existing-stays"); err != nil {
		t.Fatalf("existing connection closed after adding user: %v", err)
	}
	port2 := freePort(t)
	client2, cancel2 := startClient(t, port2, serverPort, string(second.Material), "", false)
	defer func() { _ = client2.Close(); cancel2() }()
	conn2, err := socksDial(port2, targetPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if err := echoRoundTrip(conn2, "second-user"); err != nil {
		t.Fatal(err)
	}

	removed := *cfg
	removed.Users = []User{second}
	if _, err := runtime.Apply(&removed, target, time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("removed user connection remained open")
	}
	if revoked, dialErr := socksDial(clientPort, targetPort); dialErr == nil {
		if echoErr := echoRoundTrip(revoked, "removed"); echoErr == nil {
			_ = revoked.Close()
			t.Fatal("removed user was accepted")
		}
		_ = revoked.Close()
	}
	_ = client
}

func netipAddrPortFromPort(port uint16) netip.AddrPort {
	return netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))
}

func TestRuntimeTLSAndParseCertificate(t *testing.T) {
	dir := t.TempDir()
	targetPort, stop := startEcho(t)
	defer stop()
	target := netipAddrPortFromPort(targetPort)
	serverPort := freePort(t)
	cfg, fingerprint, _ := testConfig(t, dir, serverPort, true)
	// ParseConfig must accept the exact private material layout.
	raw := buildPlanForTest(t, cfg, fingerprint)
	parsed, err := ParseConfig(raw, []byte("0123456789abcdef"), 1, time.Now().Add(time.Hour).UnixMilli(), time.Now().Add(time.Hour), dir, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := New(parsed, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	clientPort := freePort(t)
	client, cancel := startClient(t, clientPort, serverPort, string(cfg.Users[0].Material), cfg.Inbounds[0].CertPath, true)
	defer func() { _ = client.Close(); cancel() }()
	conn, err := socksDial(clientPort, targetPort)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := echoRoundTrip(conn, "vless-tls"); err != nil {
		t.Fatal(err)
	}
}

func buildPlanForTest(t *testing.T, cfg *Config, fingerprint []byte) *artifact.ProxyPlan {
	t.Helper()
	in := &artifact.Inbound{
		EndpointId: cfg.Inbounds[0].EndpointID[:], RealmId: cfg.Inbounds[0].RealmID[:],
		Protocol: "vless", LinkTransport: "tcp", SecurityMode: cfg.Inbounds[0].Security,
		FlowKey: cfg.Inbounds[0].Flow, RequireDisconnect: true, RequireAccounting: true,
		Listener:             &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: uint32(cfg.Inbounds[0].Port), Transport: artifact.Listener_TCP},
		SealedCertificateRef: fingerprint,
	}
	binding := &access.Binding{
		PrincipalId: cfg.Users[0].Principal[:], CredentialId: cfg.Users[0].Credential[:],
		Generation: 1, EntitlementId: []byte{7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, RealmId: cfg.Inbounds[0].RealmID[:],
		EndpointIds: [][]byte{cfg.Inbounds[0].EndpointID[:]}, ValidFromMs: cfg.Users[0].From.UnixMilli(), ValidUntilMs: cfg.Users[0].Until.UnixMilli(),
		Identity: &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: "vless", SealedMaterial: cfg.Users[0].Material}},
	}
	return &artifact.ProxyPlan{Inbounds: []*artifact.Inbound{in}, Access: &access.AccessBundle{
		AssignmentId: []byte("0123456789abcdef"), Revision: 1, FullSnapshot: true, ExpiresAtMs: cfg.Until.UnixMilli(),
		Grants: []*access.Grant{testGrant(binding.EntitlementId)}, Upsert: []*access.Binding{binding},
	}}
}

func TestNoCertificateRejected(t *testing.T) {
	dir := t.TempDir()
	target := netip.MustParseAddrPort("127.0.0.1:18094")
	cfg, fingerprint, _ := testConfig(t, dir, 443, true)
	plan := buildPlanForTest(t, cfg, fingerprint)
	plan.Inbounds[0].SealedCertificateRef = nil
	if _, err := ParseConfig(plan, []byte("0123456789abcdef"), 1, time.Now().Add(time.Hour).UnixMilli(),
		time.Now().Add(time.Hour), dir, target, time.Now()); err == nil {
		t.Fatal("TLS without certificate accepted")
	}
}

func TestParserRejectsWrongProtocol(t *testing.T) {
	plan := &artifact.ProxyPlan{Inbounds: []*artifact.Inbound{{
		Protocol: "trojan", LinkTransport: "tcp", SecurityMode: "none", EndpointId: []byte{1}, RealmId: []byte{2},
		Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: 1, Transport: artifact.Listener_TCP},
	}}}
	if _, err := ParseConfig(plan, []byte("0123456789abcdef"), 1, time.Now().Add(time.Hour).UnixMilli(),
		time.Now().Add(time.Hour), t.TempDir(), netip.MustParseAddrPort("127.0.0.1:2"), time.Now()); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}

func TestGrantSelectionExpiryAndReloadBudget(t *testing.T) {
	dir := t.TempDir()
	cfg, fp, _ := testConfig(t, dir, freePort(t), true)
	target := netipAddrPortFromPort(freePort(t))
	plan := buildPlanForTest(t, cfg, fp)
	specific := testGrant(plan.Access.Grants[0].EntitlementId)
	specific.Id[0] = 3
	specific.PrincipalId = plan.Access.Upsert[0].PrincipalId
	specific.ReservedUnits = 10
	specific.ValidUntilMs = time.Now().Add(2 * time.Minute).UnixMilli()
	plan.Access.Grants = append(plan.Access.Grants, specific)
	cfg, err := ParseConfig(plan, plan.Access.AssignmentId, 1, cfg.Until.UnixMilli(), cfg.Until, dir, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	user := cfg.Users[0]
	if user.Grant != [16]byte(specific.Id) || user.Until.UnixMilli() != specific.ValidUntilMs {
		t.Fatal("principal grant not selected or expiry ignored")
	}
	r, err := New(cfg, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.tracker.limitFor(user.Key).take(7) {
		t.Fatal("initial budget")
	}
	for _, port := range []uint16{cfg.Inbounds[0].Port, freePort(t)} {
		next := *cfg
		next.Inbounds = append([]Inbound{}, cfg.Inbounds...)
		next.Inbounds[0].Port = port
		if _, err = r.Apply(&next, target, time.Now()); err != nil {
			t.Fatal(err)
		}
		if limit := r.tracker.limitFor(user.Key); limit == nil || limit.take(4) || limit.remaining.Load() != 3 {
			t.Fatal("snapshot replenished a partially consumed grant")
		}
	}

	unavailable, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unavailable.Close()
	rejected := *cfg
	rejected.Inbounds = append([]Inbound{}, cfg.Inbounds...)
	rejected.Inbounds[0].Port = uint16(unavailable.Addr().(*net.TCPAddr).Port)
	if _, err = r.Apply(&rejected, target, time.Now()); err == nil || !r.Active(time.Now()) {
		t.Fatal("failed replacement lost previous runtime")
	}
	if limit := r.tracker.limitFor(user.Key); limit == nil || limit.remaining.Load() != 3 {
		t.Fatal("rollback replenished quota")
	}
}
