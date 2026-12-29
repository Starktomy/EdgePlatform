package challengemail

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	sender    = "noreply@example.test"
	recipient = "someone@example.test"
	testCode  = "001234"
)

func passwordFile(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInvalidConfigurationAndMessage(t *testing.T) {
	pw := passwordFile(t, "fixture")
	world := passwordFile(t, "fixture")
	if err := os.Chmod(world, 0644); err != nil {
		t.Fatal(err)
	}
	address := "127.0.0.1:465"
	for _, c := range []Config{
		{From: sender}, {Address: address}, {Address: ":465", From: sender},
		{Address: "mail:0", From: sender}, {Address: "mail:65536", From: sender},
		{Address: address, From: sender + "\r\nBcc: another@example.test"},
		{Address: address, From: "Name <" + sender + ">"},
		{Address: address, From: sender, Username: "operator"},
		{Address: address, From: sender, PasswordFile: pw},
		{Address: address, From: sender, Username: "operator", PasswordFile: world},
		{Address: address, From: sender, Username: "operator", PasswordFile: "relative"},
		{Address: address, From: sender, Username: "operator", PasswordFile: passwordFile(t, "fixture\n\n")},
		{Address: address, From: sender, Username: "operator", PasswordFile: passwordFile(t, "\n")},
	} {
		if _, err := New(c); err == nil || strings.Contains(err.Error(), "fixture") {
			t.Fatal("bad SMTP configuration accepted or disclosed")
		}
	}
	send, err := New(Config{Address: address, From: sender})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, input := range [][3]string{
		{recipient + "\r\nBcc: " + sender, "register", testCode},
		{recipient + ", " + sender, "register", testCode},
		{recipient, "other", testCode},
		{recipient, "register", "12345\n"},
		{recipient, "staff_mfa", "1234567"},
	} {
		if err := send(ctx, input[0], input[1], input[2]); err == nil || errors.Is(err, context.Canceled) {
			t.Fatal("invalid message reached transport")
		}
	}
}

// A private CA and leaf allow tests to exercise the real implicit TLS handshake
// without changing system roots or connecting to any external mail server.
type relay struct {
	*net.TCPListener
	roots  *x509.CertPool
	server *tls.Config
}

func testRelay(t *testing.T, validIP bool) relay {
	t.Helper()
	start := time.Now().Add(-time.Minute)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: start.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		DNSNames: []string{"relay.example.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	ip := net.IPv4(127, 0, 0, 1)
	if validIP {
		leaf.IPAddresses = []net.IP{ip}
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if err := listener.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return relay{listener, pool, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
}

func (r relay) start(t *testing.T, ctx context.Context, purpose, password string) (*tls.Conn, <-chan error) {
	t.Helper()
	c := Config{Address: r.Addr().String(), From: sender}
	if password != "" {
		c.Username = "user"
		c.PasswordFile = passwordFile(t, password+"\r\n")
	}
	send, err := newSender(c, r.roots)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- send(ctx, recipient, purpose, testCode) }()
	conn, err := r.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return tls.Server(conn, r.server), done
}

func TestChallengeDelivery(t *testing.T) {
	for _, tc := range []struct {
		name, purpose, action, password string
		reject                          bool
	}{
		{"registration", "register", "客户注册", "", false},
		{"recovery", "recover", "客户找回密码", "", false},
		{"customer login", "customer_mfa", "客户登录", "", false},
		{"customer enable", "customer_mfa_enable", "开启登录二次验证", "", false},
		{"customer disable", "customer_mfa_disable", "关闭登录二次验证", "", false},
		{"staff", "staff_mfa", "员工登录", " synthetic password ", false},
		{"data rejection", "staff_mfa", "员工登录", "secret", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testRelay(t, true)
			conn, done := r.start(t, t.Context(), tc.purpose, tc.password)
			s := textproto.NewConn(conn)
			exchange := func(reply, command string) {
				t.Helper()
				if err := s.PrintfLine("%s", reply); err != nil {
					t.Fatal(err)
				}
				line, err := s.ReadLine()
				if err != nil || line != command {
					t.Fatal("unexpected SMTP command")
				}
			}
			exchange("220 ready", "EHLO localhost")
			response := "250-test\r\n250 AUTH LOGIN PLAIN"
			if tc.password != "" {
				token := base64.StdEncoding.EncodeToString([]byte("\x00user\x00" + tc.password))
				exchange(response, "AUTH PLAIN "+token)
				response = "235 ok"
			}
			exchange(response, "MAIL FROM:<"+sender+">")
			exchange("250 ok", "RCPT TO:<"+recipient+">")
			exchange("250 ok", "DATA")
			if err := s.PrintfLine("354 continue"); err != nil {
				t.Fatal(err)
			}
			raw, err := s.ReadDotBytes()
			if err != nil {
				t.Fatal(err)
			}
			msg, err := mail.ReadMessage(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
			if err != nil || !strings.Contains(subject, tc.action) || strings.Contains(subject, testCode) ||
				msg.Header.Get("To") != "<"+recipient+">" || msg.Header.Get("From") != "EdgePlatform <"+sender+">" {
				t.Fatal("incorrect verification mail headers")
			}
			body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil || !strings.Contains(string(body), tc.action) || !strings.Contains(string(body), "\n"+testCode+"\n") {
				t.Fatal("incorrect verification mail body")
			}
			if tc.reject {
				if err := s.PrintfLine("550 %s %s %s", testCode, tc.password, recipient); err != nil {
					t.Fatal(err)
				}
				err := <-done
				if err == nil || strings.Contains(err.Error(), testCode) || strings.Contains(err.Error(), tc.password) || strings.Contains(err.Error(), recipient) {
					t.Fatal("rejection ignored or relay response leaked")
				}
				return
			}
			exchange("250 accepted", "QUIT")
			// The relay can close without acknowledging QUIT after acceptance.
			s.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVerifyServerIdentity(t *testing.T) {
	for _, wrongHost := range []bool{false, true} {
		r := testRelay(t, !wrongHost)
		if !wrongHost {
			r.roots = x509.NewCertPool()
		}
		conn, done := r.start(t, t.Context(), "register", "secret")
		if conn.Handshake() == nil || <-done == nil {
			t.Fatal("accepted invalid server identity")
		}
	}
}

func TestCancelAfterHandshake(t *testing.T) {
	r := testRelay(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, done := r.start(t, ctx, "register", "")
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("lost cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked on SMTP greeting after cancellation")
	}
}

func TestHandshakeDeadline(t *testing.T) {
	r := testRelay(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	_, done := r.start(t, ctx, "register", "")
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("lost handshake deadline")
	}
}

func TestMissingAuthMechanismDoesNotFallBack(t *testing.T) {
	r := testRelay(t, true)
	conn, done := r.start(t, t.Context(), "register", "secret")
	s := textproto.NewConn(conn)
	if err := s.PrintfLine("220 ready"); err != nil {
		t.Fatal(err)
	}
	if line, err := s.ReadLine(); err != nil || line != "EHLO localhost" {
		t.Fatal("missing SMTP greeting")
	}
	if err := s.PrintfLine("250-test\r\n250 AUTH LOGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadLine(); !errors.Is(err, io.EOF) {
		t.Fatal("sender did not close the session on unsupported authentication")
	}
	if <-done == nil {
		t.Fatal("unavailable authentication treated as delivery")
	}
}
