package httpapi

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
	"edge.local/platform/apps/api/internal/subscription"
)

func TestDedicatedSubscriptionHostAndSilentErrors(t *testing.T) {
	s := &server{
		Config: Config{
			Audience:     Customer,
			Origin:       "https://portal.example.test",
			Key:          make([]byte, 32),
			Subscription: &subscription.Service{},
		},
		subDelivery: platformsettings.SubscriptionDelivery{
			Domains:           []string{"sub1.example.test", "sub2.example.test"},
			PathTemplate:      "/assets/v2/cfg-{token}-r1.json",
			Rotation:          "round_robin",
			DisablePortalPath: true,
			SilentErrors:      true,
		},
		subDeliveryAt: time.Now().Add(time.Minute),
	}

	// Simulate dedicated subscription host with TLS terminated.
	checkSilent := func(req *http.Request) *httptest.ResponseRecorder {
		req.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		cfg := s.loadSubscriptionDelivery(req.Context())
		if cfg.MatchHost(req.Host) {
			w.Header().Del("Content-Security-Policy")
			if req.Method == http.MethodGet {
				if token, ok := cfg.ExtractTokenForHost(req.Host, req.URL); ok {
					s.serveSubscriptionToken(w, req, token, cfg)
					return w
				}
			}
			writeSilentNotFound(w)
		}
		return w
	}

	for _, path := range []string{"/", "/api/v1/catalog", "/s/badtoken", "/assets/v2/cfg-short-r1.json"} {
		req := httptest.NewRequest(http.MethodGet, "https://sub1.example.test"+path, nil)
		req.Host = "sub1.example.test"
		req.RemoteAddr = "198.51.100.10:43210"
		res := checkSilent(req)
		if res.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404", path, res.Code)
		}
		if res.Body.String() != "404 page not found\n" {
			t.Fatalf("%s body = %q", path, res.Body.String())
		}
		if res.Header().Get("X-Request-ID") != "" || res.Header().Get("Content-Security-Policy") != "" {
			t.Fatalf("%s leaked headers: %v", path, res.Header())
		}
		if !strings.HasPrefix(res.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("%s content-type = %q", path, res.Header().Get("Content-Type"))
		}
	}

	// Portal /s/{token} must also return silent 404 when DisablePortalPath is true.
	portalReq := &request{
		w:       httptest.NewRecorder(),
		Request: httptest.NewRequest(http.MethodGet, "https://portal.example.test/s/bad", nil),
	}
	out, err := s.subscriptionToken(portalReq)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := out.(silentNotFoundResponse); !ok {
		t.Fatalf("expected silentNotFoundResponse, got %T", out)
	}
}

func TestEnrichIssuedURLsMultiDomainRotation(t *testing.T) {
	s := &server{
		Config: Config{
			Audience: Customer,
			Origin:   "https://portal.example.test",
			Key:      make([]byte, 32),
		},
		subDelivery: platformsettings.SubscriptionDelivery{
			Domains: []string{"sub1.example.test", "sub2.example.test"},
			DomainTemplates: map[string]string{
				"sub1.example.test": "/pkg/2026/{t1}/{t2}/manifest.json",
			},
			PathTemplate: "/assets/v2/app.json?v={token}",
			Rotation:     "round_robin",
		},
		subDeliveryAt: time.Now().Add(time.Minute),
	}
	r := &request{Request: httptest.NewRequest(http.MethodPost, "https://portal.example.test/api/v1/projects/p/proxy/subscriptions", nil)}
	first := s.enrichIssuedURLs(r, subscription.Issued{ID: "1", Value: "tok1_012345"})
	second := s.enrichIssuedURLs(r, subscription.Issued{ID: "2", Value: "tok2_6789ab"})
	if first.URL != "https://sub1.example.test/pkg/2026/tok1_/012345/manifest.json" ||
		second.URL != "https://sub2.example.test/assets/v2/app.json?v=tok2_6789ab" {
		t.Fatalf("unexpected rotation: %+v / %+v", first, second)
	}
	if len(second.URLs) != 2 || second.URLs[0] != second.URL ||
		second.URLs[1] != "https://sub1.example.test/pkg/2026/tok2_/6789ab/manifest.json" {
		t.Fatalf("unexpected backup URLs: %v", second.URLs)
	}
}
