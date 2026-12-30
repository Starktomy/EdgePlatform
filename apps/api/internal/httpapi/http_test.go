package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/identity"
)

func TestStrictRequestJSON(t *testing.T) {
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"items":[{"quantity":1}]}`, 200},
		{`{"items":[{"quantity":1,"quantity":2}]}`, 400},
		{`{"items":[],"\u0069tems":[]}`, 400},
		{`{"Items":[]}`, 400},
		{`{"items":[{"amount":10}]}`, 400},
		{`{"items":null}`, 400},
		{`{} {}`, 400},
		{`{"items": [`, 400},
		{`{"items":` + strings.Repeat("[", 17) + strings.Repeat("]", 17) + "}", 400},
		{`{"items":[{"price_id":"` + "\xff" + `"}]}`, 400},
		{strings.Repeat(" ", 64<<10) + "{}", 413},
	} {
		req := &request{Request: httptest.NewRequest("POST", "/", strings.NewReader(tc.body)), w: httptest.NewRecorder()}
		var data struct {
			Items []commerce.QuoteItem `json:"items"`
		}
		status := 200
		if err := decode(req, &data); err != nil {
			status = classify(err).status
		}
		if status != tc.status {
			t.Errorf("body %.64q: status %d, want %d", tc.body, status, tc.status)
		}
	}
}

func TestListenerIsolation(t *testing.T) {
	const portal = "https://customer.example.test"
	const console = "https://staff.example.test"
	cfg := Config{Key: make([]byte, 32), Identity: &identity.Service{}, Commerce: &commerce.Service{}}
	for _, tc := range []struct {
		audience, method, target, origin, kind string
		status                                 int
	}{
		{Customer, "GET", portal + "/api/v1/me", "", "", 401},
		{Staff, "GET", console + "/api/v1/admin/me", "", "", 401},
		{Staff, "GET", console + "/api/v1/me", "", "", 404},
		{Customer, "GET", portal + "/api/v1/admin/me", "", "", 404},
		{Customer, "GET", console + "/api/v1/me", "", "", 421},
		{Customer, "GET", "http://customer.example.test/api/v1/me", "", "", 421},
		{Customer, "POST", portal + "/api/v1/auth/sessions", console, "application/json", 403},
		{Customer, "POST", portal + "/api/v1/auth/sessions", "", "application/json", 403},
		{Staff, "POST", console + "/api/v1/admin/auth/sessions", console, "text/plain", 415},
		{Customer, "POST", portal + "/api/v1/auth/sessions", portal, "application/json", 400},
	} {
		cfg.Audience, cfg.Origin = tc.audience, portal
		if tc.audience == Staff {
			cfg.Origin = console
		}
		h, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader("{"))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", tc.kind)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("%+v: got %d", tc, w.Code)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self'") {
			t.Error("unrestricted form target")
		}
		if w.Header().Get("Cache-Control") != "private, no-store" {
			t.Error("cacheable response")
		}
	}
}

func TestPlainHTTPRequiresTrustedHTTPSProxy(t *testing.T) {
	secure := false
	proxy := netip.MustParseAddr("172.29.243.1")
	h, err := New(Config{
		Audience: Customer, Origin: "https://customer.example.test", Key: make([]byte, 32),
		Identity: &identity.Service{}, Commerce: &commerce.Service{}, TLS: &secure,
		TrustedProxyIPs: []netip.Addr{proxy},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(peer, proto string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://customer.example.test/api/v1/me", nil)
		r.RemoteAddr = peer
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := request("172.29.243.1:8080", "https").Code; got != http.StatusUnauthorized {
		t.Fatalf("trusted HTTPS proxy returned %d", got)
	}
	if got := request("192.0.2.10:8080", "https").Code; got != http.StatusMisdirectedRequest {
		t.Fatalf("untrusted proxy returned %d", got)
	}
	if got := request("172.29.243.1:8080", "http").Code; got != http.StatusMisdirectedRequest {
		t.Fatalf("plain forwarded request returned %d", got)
	}
}

func TestSignedCursor(t *testing.T) {
	s := &server{Config: Config{Audience: Customer, Key: make([]byte, 32)}}
	req := func(path, actor string) *request {
		return &request{Request: httptest.NewRequest(http.MethodGet, path, nil), principal: identity.Principal{ID: actor}}
	}
	data := []int{1, 2, 3}
	first, err := page(s, req("/org/a?limit=2", "reader"), data)
	if err != nil {
		t.Fatal(err)
	}
	c := first.(map[string]any)["next_cursor"].(string)
	path := "/org/a?cursor=" + c
	second, err := page(s, req(path, "reader"), data)
	if err != nil {
		t.Fatal(err)
	}
	last := second.(map[string]any)
	if last["next_cursor"] != nil || len(last["items"].([]int)) != 1 || last["items"].([]int)[0] != 3 {
		t.Fatal("wrong final page")
	}
	for _, r := range []*request{req(path, "other"), req("/org/b?cursor="+c, "reader"), req(path+"x", "reader"), req(path+"&cursor="+c, "reader"), req("/?limit=101", "reader"), req("/?limit=0", "reader")} {
		if _, err := page(s, r, data); err != invalid {
			t.Error("unexpectedly accepted invalid cursor or limit")
		}
	}
	s.Audience = Staff
	if _, err := page(s, req(path, "reader"), data); err != invalid {
		t.Fatal("cross-audience cursor")
	}
}

func TestListenerRateLimit(t *testing.T) {
	var l limiter
	now := time.Unix(120, 0)
	for range 24 {
		if !l.allow("127.0.0.1", now, 24) {
			t.Fatal("early limit")
		}
	}
	if l.allow("127.0.0.1", now, 24) || !l.allow("127.0.0.2", now, 24) || !l.allow("127.0.0.1", now.Add(time.Minute), 24) {
		t.Fatal("incorrect peer or window isolation")
	}
}

func TestSandboxRoutesRequireDevelopmentOrigin(t *testing.T) {
	cfg := Config{Key: make([]byte, 32), Identity: &identity.Service{}, Commerce: &commerce.Service{},
		Origin: "https://customer.example.test", Audience: Customer, SandboxCheckout: true}
	if _, err := New(cfg); err == nil {
		t.Fatal("sandbox enabled on non-local origin")
	}
	cfg.Origin = "https://localhost:28443"
	cfg.Audience = Staff
	if _, err := New(cfg); err == nil {
		t.Fatal("sandbox enabled outside customer site")
	}
	cfg.Audience = Customer
	for _, enabled := range []bool{false, true} {
		cfg.SandboxCheckout = enabled
		h, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/api/v1/organizations/a/orders/b/checkout", "/api/v1/hooks/payments/sandbox"} {
			req := httptest.NewRequest("POST", cfg.Origin+path, strings.NewReader("{}"))
			req.Header.Set("Origin", cfg.Origin)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Verified-Signature", "untrusted")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			want := 404
			if strings.HasSuffix(path, "/checkout") {
				want = 401
			}
			if w.Code != want {
				t.Fatalf("%s: enabled=%v status=%d", path, enabled, w.Code)
			}
		}
	}
}

func TestPaymentsRequireFinance(t *testing.T) {
	r := &request{principal: identity.Principal{Roles: []string{"support", "network"}}}
	if _, err := (&server{}).adminPayments(r); err != forbidden {
		t.Fatalf("insufficient role allowed: %v", err)
	}
}

func TestTrustedProxySource(t *testing.T) {
	s := server{Config: Config{TrustedProxyIPs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}}
	for _, tc := range []struct {
		peer   string
		values []string
		want   string
	}{
		{"192.0.2.2:443", []string{"198.51.100.1"}, "192.0.2.2"},
		{"192.0.2.1:443", []string{"198.51.100.1"}, "198.51.100.1"},
		{"[::ffff:192.0.2.1]:443", []string{"2001:db8::1"}, "2001:db8::1"},
		{"192.0.2.1:443", nil, ""},
		{"192.0.2.1:443", []string{"198.51.100.1", "198.51.100.2"}, ""},
		{"192.0.2.1:443", []string{"198.51.100.1, 198.51.100.2"}, ""},
		{"192.0.2.1:443", []string{"::"}, ""},
		{"192.0.2.1:443", []string{"fe80::1%eth0"}, ""},
	} {
		req := httptest.NewRequest("POST", "https://customer.example", nil)
		req.RemoteAddr = tc.peer
		for _, v := range tc.values {
			req.Header.Add("X-Forwarded-For", v)
		}
		got, ok := s.source(req)
		if (tc.want != "") != ok || ok && got.String() != tc.want {
			t.Errorf("%+v got %v, %v", tc, got, ok)
		}
	}
}

func TestWriteMediaType(t *testing.T) {
	const origin = "https://portal.example"
	s := &server{Config: Config{Origin: origin}}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, headers := range [][]string{nil, {"text/plain"}, {"application/json", "text/plain"}, {"application/json", "application/json"}, {"application/json; charset=utf-8"}} {
			req := httptest.NewRequest(method, origin+"/api/v1/me", nil)
			req.Header.Set("Origin", origin)
			req.Header["Content-Type"] = headers
			_, err := s.process(&request{Request: req}, true, nil)
			want := 415
			if method == "DELETE" || len(headers) == 1 && headers[0] == "application/json; charset=utf-8" {
				want = 401 // passes content validation, still requires a session
			}
			if got := classify(err).status; got != want {
				t.Errorf("%s %q returned %d, want %d", method, headers, got, want)
			}
		}
	}
}

func TestProxyManagedOrigin(t *testing.T) {
	plain := false
	cfg := Config{Audience: Staff, TLS: &plain, Key: make([]byte, 32),
		Identity: &identity.Service{}, Commerce: &commerce.Service{}}
	if _, err := New(cfg); err == nil {
		t.Fatal("missing proxy accepted")
	}
	cfg.TrustedProxyIPs = []netip.Addr{netip.MustParseAddr("172.29.243.1")}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLS = nil
	if _, err = New(cfg); err == nil {
		t.Fatal("unbound public TLS listener accepted")
	}
	for _, tc := range []struct {
		host, origin string
		want         int
	}{
		{"console.example.test", "https://console.example.test", 400},
		{"staff.example.test:9443", "https://staff.example.test:9443", 400},
		{"ADMIN.example.test:443", "https://admin.example.test", 400},
		{"[2001:db8::1]:9443", "https://[2001:db8::1]:9443", 400},
		{"admin.example.test", "https://evil.test", 403},
		{"admin.example.test", "", 403},
		{"user@admin.example.test", "https://user@admin.example.test", 421},
		{"admin.example.test:65536", "", 421},
		{"admin..example.test", "", 421},
		{"admin.example.test,evil.test", "", 421},
	} {
		r := httptest.NewRequest("POST", "/api/v1/admin/auth/sessions", strings.NewReader("{"))
		r.Host = tc.host
		r.RemoteAddr = "172.29.243.1:1234"
		r.Header.Set("X-Forwarded-Host", "evil.test")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-For", "192.0.2.2")
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("host %q origin %q returned %d, want %d", tc.host, tc.origin, w.Code, tc.want)
		}
		for _, ip := range []string{"172.29.243.1:1234", "192.0.2.5:1234"} {
			r.RemoteAddr = ip
			if ip == "172.29.243.1:1234" {
				r.Header.Add("X-Forwarded-Proto", "https")
			} else {
				r.Header.Set("X-Forwarded-Proto", "https")
			}
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 421 {
				t.Fatalf("trusted unverified proxy statement for %s", ip)
			}
		}
	}
}

func TestPublicNodeInstallerEndpoint(t *testing.T) {
	for _, audience := range []string{Staff, Customer} {
		origin := "https://portal.example.test"
		if audience == Staff {
			origin = "https://console.example.test"
		}
		hUnconfigured, err := New(Config{
			Audience: audience, Origin: origin, Key: make([]byte, 32),
			Identity: &identity.Service{}, Commerce: &commerce.Service{},
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, origin+"/api/v1/public/node-installer", nil)
		r.RemoteAddr = "198.51.100.10:1234"
		w := httptest.NewRecorder()
		hUnconfigured.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s unconfigured returned %d, want 503", audience, w.Code)
		}

		hReady, err := New(Config{
			Audience: audience, Origin: origin, Key: make([]byte, 32),
			Identity: &identity.Service{}, Commerce: &commerce.Service{},
			NodeInstaller: func() string { return "#!/bin/sh\necho ok\n" },
		})
		if err != nil {
			t.Fatal(err)
		}
		w2 := httptest.NewRecorder()
		hReady.ServeHTTP(w2, r)
		if w2.Code != http.StatusOK || !strings.HasPrefix(w2.Header().Get("Content-Type"), "text/x-shellscript") || w2.Body.String() != "#!/bin/sh\necho ok\n" {
			t.Fatalf("%s configured returned %d ct=%q body=%q", audience, w2.Code, w2.Header().Get("Content-Type"), w2.Body.String())
		}

		rCA := httptest.NewRequest(http.MethodGet, origin+"/api/v1/public/control-ca.pem", nil)
		rCA.RemoteAddr = "198.51.100.11:1234"
		wCA := httptest.NewRecorder()
		hUnconfigured.ServeHTTP(wCA, rCA)
		if wCA.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s unconfigured CA returned %d, want 503", audience, wCA.Code)
		}
		hCA, err := New(Config{
			Audience: audience, Origin: origin, Key: make([]byte, 32),
			Identity: &identity.Service{}, Commerce: &commerce.Service{},
			PublicCA: func() string { return "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n" },
		})
		if err != nil {
			t.Fatal(err)
		}
		wCA2 := httptest.NewRecorder()
		hCA.ServeHTTP(wCA2, rCA)
		if wCA2.Code != http.StatusOK || wCA2.Header().Get("Content-Type") != "application/x-pem-file" || !strings.Contains(wCA2.Body.String(), "BEGIN CERTIFICATE") {
			t.Fatalf("%s configured CA returned %d ct=%q", audience, wCA2.Code, wCA2.Header().Get("Content-Type"))
		}
	}
}
