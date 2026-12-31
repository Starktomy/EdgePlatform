package singbox

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"github.com/sagernet/quic-go/http3"
	"golang.org/x/net/http2"
)

func TestNaiveHotUserUpdates(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test certificate")
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	for _, transport := range []string{"tcp", "quic"} {
		t.Run(transport, func(t *testing.T) {
			targetPort, stop := startEcho(t)
			t.Cleanup(stop)
			target := netip.AddrPortFrom(loopback, targetPort)
			port := freePort(t)
			clientTLS := &tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS12}
			client := &http.Client{Timeout: 10 * time.Second}
			wantHTTP := 2
			if transport == "quic" {
				port = quicFreeUDPPort(t)
				h3 := &http3.Transport{TLSClientConfig: clientTLS}
				t.Cleanup(func() { _ = h3.Close() })
				client.Transport = h3
				wantHTTP = 3
			} else {
				client.Transport = &http2.Transport{TLSClientConfig: clientTLS}
				t.Cleanup(client.CloseIdleConnections)
			}
			cfg := tcpServerConfig(t, "naive", port, cert, key)
			cfg.Inbounds[0].Transport = transport
			if transport == "quic" {
				cfg.Inbounds[0].Options.CongestionControl = "cubic"
			}
			old := cfg.Users[0]
			other := userFor("naive", old, 5, 6, 1, alternativeMaterial("naive"))
			// Reuse the same login with a new password and generation.
			username, _, _ := splitUserPassword(old.Material)
			_, password, _ := splitUserPassword(rotatedMaterial("naive"))
			rotated := userFor("naive", old, 3, 4, 2, []byte(username+"\n"+password))
			cfg.Users = nil
			server, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Close)
			instance := server.box
			apply := func(users ...User) {
				t.Helper()
				next := copyConfig(cfg)
				next.Users = users
				if _, err := server.Apply(next, target, time.Now()); err != nil {
					t.Fatal(err)
				}
				if server.box != instance {
					t.Fatal("user update restarted the listener")
				}
			}
			connect := func(user User, status int) *naiveTestStream {
				t.Helper()
				reader, writer := io.Pipe()
				t.Cleanup(func() { _ = writer.Close() })
				req, err := http.NewRequestWithContext(t.Context(), http.MethodConnect, "https://"+netip.AddrPortFrom(loopback, port).String(), reader)
				if err != nil {
					t.Fatal(err)
				}
				req.Host = target.String()
				naiveTestAuthorize(req, user)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = resp.Body.Close() })
				if resp.StatusCode != status || resp.ProtoMajor != wantHTTP {
					t.Fatalf("got %s status %d, want HTTP/%d status %d", resp.Proto, resp.StatusCode, wantHTTP, status)
				}
				return &naiveTestStream{writer, resp.Body}
			}
			connect(old, http.StatusProxyAuthRequired)
			apply(old, other)
			retired := connect(old, http.StatusOK)
			retired.echo(t, "before")
			kept := connect(other, http.StatusOK)
			kept.echo(t, "keep")
			// Rotate between authentication and routing for a pending request.
			// Its old login must not get the new owner's quota or policy.
			pending := httptest.NewRequestWithContext(t.Context(), http.MethodConnect, target.String(), bytes.NewReader([]byte{0, 1, 0, 'x'}))
			naiveTestAuthorize(pending, old)
			h, _ := instance.Inbound().Get(cfg.Inbounds[0].Tag)
			w := &naiveTestFlush{httptest.NewRecorder(), func() { apply(rotated, other) }}
			h.(http.Handler).ServeHTTP(w, pending)
			if !w.Flushed || w.Code != http.StatusOK || server.Stats(rotated.Key).Up != 0 {
				t.Fatal("request crossed credential generations")
			}
			if server.Stats(old.Key).Active != 0 {
				t.Fatal("retired credentials still have an active stream")
			}
			kept.echo(t, "still-open")
			connect(old, http.StatusProxyAuthRequired)
			connect(rotated, http.StatusOK).echo(t, "after")
			apply()
			if server.ActiveConnections() != 0 {
				t.Fatal("active streams remain after removing all users")
			}
			// Zero-user non-CONNECT or missing-Padding requests return 400.
			badReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/", port), nil)
			badResp, err := client.Do(badReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = badResp.Body.Close()
			if badResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("zero-user GET status = %d, want 400", badResp.StatusCode)
			}
			connect(rotated, http.StatusProxyAuthRequired)
			apply(other)
			connect(other, http.StatusOK).echo(t, "restored")

			// Verify HTTP/3 shutdown does not linger on active/idle QUIC connections.
			if transport == "quic" {
				done := make(chan struct{})
				go func() {
					server.Close()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("Naive HTTP/3 Close() lingered instead of closing promptly")
				}
			}
		})
	}
}

func TestNaiveZeroUserRejectsHTTP11KeepAlive(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test certificate")
	}
	targetPort, stop := startEcho(t)
	defer stop()
	target := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), targetPort)
	port := freePort(t)
	cfg := tcpServerConfig(t, "naive", port, cert, key)
	cfg.Users = nil
	server, err := New(cfg, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: "localhost",
				RootCAs:    roots,
				NextProtos: []string{"http/1.1"},
			},
		},
	}
	defer client.CloseIdleConnections()
	_, err = client.Get(fmt.Sprintf("https://127.0.0.1:%d/", port))
	if err == nil {
		t.Fatal("expected HTTP/1.1 non-CONNECT request to be hijacked and closed")
	}
}

func naiveTestAuthorize(req *http.Request, user User) {
	req.Header.Set("Padding", "1")
	auth := bytes.Replace(user.Material, []byte("\n"), []byte(":"), 1)
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString(auth))
}

type naiveTestFlush struct {
	*httptest.ResponseRecorder
	publish func()
}

func (w *naiveTestFlush) Flush() {
	if !w.Flushed {
		w.publish()
	}
	w.ResponseRecorder.Flush()
}

type naiveTestStream struct {
	writer io.Writer
	reader io.Reader
}

// The first eight frames in either direction use a length and padding prefix.
func (s *naiveTestStream) echo(t *testing.T, payload string) {
	t.Helper()
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(payload)))
	frame = append(frame, 0)
	if _, err := s.writer.Write(append(frame, payload...)); err != nil {
		t.Fatal(err)
	}
	var header [3]byte
	if _, err := io.ReadFull(s.reader, header[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[:2]))
	if _, err := io.ReadFull(s.reader, body); err != nil || string(body) != payload {
		t.Fatalf("echo = %q, %v, want %q", body, err, payload)
	}
	if _, err := io.CopyN(io.Discard, s.reader, int64(header[2])); err != nil {
		t.Fatal(err)
	}
}

func TestNaiveTransportValidation(t *testing.T) {
	handler := naiveHandler{}
	newInbound := func() *artifact.Inbound {
		return quicPlan("naive", 443, make([]byte, 32), nil).Inbounds[0]
	}
	for _, cc := range []string{"", "bbr", "cubic", "reno"} {
		in := newInbound()
		in.Singbox.CongestionControl = cc
		if err := handler.ValidateInbound(in); err != nil {
			t.Errorf("congestion control %q rejected: %v", cc, err)
		}
	}
	for name, change := range map[string]func(*artifact.Inbound){
		"missing TLS":       func(in *artifact.Inbound) { in.SecurityMode = "none" },
		"missing cert":      func(in *artifact.Inbound) { in.SealedCertificateRef = nil },
		"wrong listener":    func(in *artifact.Inbound) { in.Listener.Transport = artifact.Listener_TCP },
		"UDP disabled":      func(in *artifact.Inbound) { in.Udp = false },
		"client-only bbr2":  func(in *artifact.Inbound) { in.Singbox.CongestionControl = "bbr2" },
		"invalid algorithm": func(in *artifact.Inbound) { in.Singbox.CongestionControl = "unknown" },
		"unexpected path":   func(in *artifact.Inbound) { in.Singbox.WsPath = "/ws" },
		"TCP with QUIC options": func(in *artifact.Inbound) {
			in.LinkTransport, in.Listener.Transport, in.Udp = "tcp", artifact.Listener_TCP, false
			in.Singbox.CongestionControl = "cubic"
		},
		"TCP with kTLS": func(in *artifact.Inbound) {
			in.LinkTransport, in.Listener.Transport, in.Udp = "tcp", artifact.Listener_TCP, false
			in.Singbox.KernelTx = true
		},
	} {
		in := newInbound()
		change(in)
		if err := handler.ValidateInbound(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
