package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestReplicaKeys(t *testing.T) {
	master := randomKey()
	if _, _, err := webKeys(master[:31], "staff"); err == nil {
		t.Fatal("short master accepted")
	}
	seen := map[string]bool{}
	for _, role := range []string{"customer", "staff"} {
		a, b, err := webKeys(master, role)
		if err != nil {
			t.Fatal(err)
		}
		otherA, otherB, err := webKeys(bytes.Clone(master), role)
		if err != nil || !bytes.Equal(a, otherA) || !bytes.Equal(b, otherB) {
			t.Fatal("replica mismatch")
		}
		for _, key := range [][]byte{a, b} {
			if len(key) != 32 || seen[string(key)] || bytes.Equal(key, master) {
				t.Fatal("key was reused")
			}
			seen[string(key)] = true
		}
	}
}

func TestReplicaHealth(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	checks := 0
	var problem error
	h := withHealth(ctx, "https://portal.example", true, func(call context.Context) error {
		checks++
		if _, ok := call.Deadline(); !ok {
			t.Fatal("unbounded readiness probe")
		}
		return problem
	}, http.NotFoundHandler())
	assert := func(method, url string, want int) {
		t.Helper()
		out := httptest.NewRecorder()
		h.ServeHTTP(out, httptest.NewRequest(method, url, nil))
		if out.Code != want || bytes.Contains(out.Body.Bytes(), []byte("sensitive")) {
			t.Fatalf("%s %s got %d", method, url, out.Code)
		}
	}
	assert("GET", "https://portal.example/readyz", 200)
	assert("GET", "http://portal.example/readyz", 421)
	assert("GET", "https://console.example/readyz", 421)
	assert("POST", "https://portal.example/readyz", 405)
	assert("GET", "https://portal.example/other", 404)
	problem = errors.New("sensitive")
	assert("HEAD", "https://portal.example/readyz", 503)
	assert("GET", "https://portal.example/livez", 200)
	problem = nil
	assert("GET", "https://portal.example/readyz", 200)
	stop()
	assert("GET", "https://portal.example/readyz", 503)
	if checks != 3 {
		t.Fatal("unexpected database probes")
	}
}

func TestProductionHTTPSPolicy(t *testing.T) {
	const origin = "https://portal.example"
	for _, tc := range []struct {
		production bool
		url, want  string
	}{
		{true, origin + "/", "max-age=86400"},
		{true, origin + "/livez", "max-age=86400"},
		{true, "https://console.example/livez", ""},
		{true, "http://portal.example/", ""},
		{false, origin + "/", ""},
		{false, origin + "/livez", ""},
	} {
		h := withHealth(t.Context(), origin, tc.production, nil, http.NotFoundHandler())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", tc.url, nil))
		if got := w.Header().Get("Strict-Transport-Security"); got != tc.want {
			t.Errorf("host policy for %s (production %v) = %q", tc.url, tc.production, got)
		}
	}
}

func TestForwardedHTTPSHealthRequiresTrustedProxy(t *testing.T) {
	trusted := []netip.Addr{netip.MustParseAddr("172.29.243.1")}
	h := withHealthMode(t.Context(), "https://portal.example", true, false, trusted, nil, http.NotFoundHandler())
	request := func(proto, peer string, values ...string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://portal.example/livez", nil)
		r.RemoteAddr = peer
		for _, value := range values {
			r.Header.Add("X-Forwarded-Proto", value)
		}
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		h.ServeHTTP(w, r)
		return w.Code
	}
	if got := request("https", "172.29.243.1:8080"); got != http.StatusOK {
		t.Fatalf("trusted HTTPS proxy returned %d", got)
	}
	if got := request("https", "192.0.2.10:8080"); got != http.StatusMisdirectedRequest {
		t.Fatalf("untrusted proxy returned %d", got)
	}
	if got := request("http", "172.29.243.1:8080"); got != http.StatusMisdirectedRequest {
		t.Fatalf("plain forwarded request returned %d", got)
	}
	if got := request("", "172.29.243.1:8080", "https", "https"); got != http.StatusMisdirectedRequest {
		t.Fatalf("duplicate forwarded protocol returned %d", got)
	}
}
