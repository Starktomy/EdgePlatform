package singbox

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/proxyidentity"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

func trustedTestTLS(t *testing.T, certificate string) *tls.Config {
	t.Helper()
	raw, err := os.ReadFile(certificate)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		t.Fatal("failed to load test certificate")
	}
	return &tls.Config{ServerName: "localhost", RootCAs: roots, MinVersion: tls.VersionTLS13}
}

func TestECHClientHelloAccepted(t *testing.T) {
	cert, _ := quicCertificate(t, t.TempDir())
	id := [16]byte{9}
	public, private, err := proxyidentity.DeriveECH(bytes.Repeat([]byte{3}, 32), id[:], "outer.example.test")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(public))
	if block == nil || block.Type != "ECH CONFIGS" {
		t.Fatal("missing public config")
	}
	port := quicFreeTCPPort(t)
	cfg := &Config{Until: time.Now().Add(time.Hour), Inbounds: []Inbound{{
		EndpointID: id, Tag: fmt.Sprintf("singbox-%x", id), Port: port, Protocol: "vless", Transport: "tcp", Security: "tls",
		CertPath: cert, KeyPath: strings.TrimSuffix(cert, ".crt") + ".key", Options: InboundOptions{ECHKey: private},
	}}}
	rt, err := New(cfg, netip.MustParseAddrPort("127.0.0.1:18082"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	client := trustedTestTLS(t, cert)
	client.EncryptedClientHelloConfigList = block.Bytes
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", port), client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.ConnectionState().ECHAccepted {
		t.Fatal("server did not accept ECH")
	}
}

func TestMasqueradeHTTP3(t *testing.T) {
	dir := t.TempDir()
	cert, digest := quicCertificate(t, dir)
	site := filepath.Join(dir, "masquerade", "public")
	if err := os.MkdirAll(filepath.Join(site, "empty"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"index.html", ".env"} {
		if err := os.WriteFile(filepath.Join(site, name), []byte("home"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]string{{cert, "link"}, {filepath.Dir(cert), "escape"}, {site, "../alias"}} {
		if err := os.Symlink(pair[0], filepath.Join(site, pair[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(cert, filepath.Join(site, "hardlink")); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"string", "file", "proxy"} {
		t.Run(mode, func(t *testing.T) {
			port := quicFreeUDPPort(t)
			plan := quicPlan("hysteria2", port, digest, quicMaterial("hysteria2"))
			o := &artifact.SingBoxOptions{MasqueradeType: mode}
			switch mode {
			case "file":
				o.MasqueradeDirectory = "public"
			case "string":
				o.MasqueradeStatus, o.MasqueradeContent, o.MasqueradeContentType = 201, "created", "text/plain"
			case "proxy":
				o.MasqueradeUrl = "https://site.example.test/assets"
			}
			plan.Inbounds[0].Singbox = o
			target := netip.MustParseAddrPort("127.0.0.1:18082")
			cfg := quicParse(t, plan, dir, target)
			if mode == "proxy" {
				if rt, err := New(cfg, target, time.Now()); err == nil {
					rt.Close()
					t.Fatal("proxy accepted without public egress")
				}
				cfg.PublicEgress = true
			}
			rt, err := New(cfg, target, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close()
			transport := &http3.Transport{TLSClientConfig: trustedTestTLS(t, cert)}
			defer transport.Close()
			client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			check := func(method, path string, code int, body string) {
				t.Helper()
				req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("https://127.0.0.1:%d%s", port, path), nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err != nil || resp.ProtoMajor != 3 || resp.StatusCode != code || body != "" && body != string(data) {
					t.Fatalf("%s %s: HTTP/%d %d, body length %d, err %v", method, path, resp.ProtoMajor, resp.StatusCode, len(data), err)
				}
				if mode == "string" && resp.Header.Get("Content-Type") != "text/plain" {
					t.Error("content type was lost")
				}
			}
			switch mode {
			case "file":
				check("GET", "/", 200, "home")
				for _, path := range []string{"/link", "/hardlink", "/escape/" + filepath.Base(cert), "/.env", "/empty/", "/%2e%2e/.env"} {
					check("GET", path, 404, "")
				}
				rt.Close()
				cfg.Inbounds[0].Options.MasqueradeDirectory = "alias"
				if linked, err := New(cfg, target, time.Now()); err == nil {
					linked.Close()
					t.Fatal("followed a symlink in the site name")
				}
			case "string":
				check("GET", "/", 201, "created")
			case "proxy":
				// Reject before dialing. A separate mock covers successful forwarding.
				check("POST", "/auth", 404, "")
			}
		})
	}
}

type siteTransport func(*http.Request) (*http.Response, error)

func (f siteTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMasqueradeConfinesOriginAndCredentials(t *testing.T) {
	origin, _ := url.Parse("https://public.example.test/web/")
	calls := 0
	h := proxySite(origin, siteTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://public.example.test/web/logo" || r.Host != origin.Host || len(r.Header) != 0 || r.Body != nil {
			t.Fatal("unexpected forwarded request")
		}
		status := 200
		if calls > 1 {
			status = 302
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("public")),
			Header: http.Header{"Set-Cookie": {"private"}, "Location": {"https://other.example.test/"}, "Content-Type": {"text/plain"}}}, nil
	}))
	for i, path := range []string{"/logo?token=private", "/logo", "//other.test/logo", "/../logo", "/%2e%2e/logo"} {
		req := httptest.NewRequest("GET", "https://other.example.test"+path, strings.NewReader("private"))
		req.Header.Set("Authorization", "private")
		req.Header.Set("Hysteria-Auth", "private")
		req.Header.Set("Cookie", "session=private")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" ||
			i == 0 && (w.Code != 200 || w.Body.String() != "public") || i != 0 && w.Code != 404 {
			t.Fatalf("unexpected response for %s, status %d", path, w.Code)
		}
	}
	if calls != 2 {
		t.Fatalf("origin calls = %d", calls)
	}
}

func TestMasqueradeBodyCapAndStatusValidation(t *testing.T) {
	origin, _ := url.Parse("https://public.example.test/")
	oversized := strings.Repeat("a", maxMasqueradeBodyBytes+4096)
	h := proxySite(origin, siteTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(oversized)),
			Header:     http.Header{"Content-Type": {"text/plain"}},
		}, nil
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://public.example.test/large", nil))
	if w.Code != 200 || w.Body.Len() != maxMasqueradeBodyBytes {
		t.Fatalf("proxy body len = %d, want %d", w.Body.Len(), maxMasqueradeBodyBytes)
	}

	for _, status := range []int{0, 101, 600} {
		scope := adapter.NewScope(t.Context(), nil)
		_, err := newMasquerade(scope, t.TempDir(), &option.Hysteria2Masquerade{
			Type:          "string",
			StringOptions: option.Hysteria2MasqueradeString{StatusCode: status, Content: "x"},
		}, struct{ IPv4, IPv6 netip.Addr }{})
		if err == nil {
			t.Errorf("accepted invalid string masquerade status %d", status)
		}
	}
}
