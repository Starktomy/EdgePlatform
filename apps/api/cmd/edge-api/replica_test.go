package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
