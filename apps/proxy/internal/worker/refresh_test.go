package worker

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
)

func TestRefreshAndExpiry(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "live")
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	w := f.open()
	password := hash(t, "test")
	applySnapshot(t, w, f.request(f.plan(1, 1, password)), control.ResultState_VERIFIED)
	tunnel := f.requestHTTP("CONNECT", f.target, "test", http.StatusOK)
	// Shorten the first lease, then extend it. The previous timer must
	// never interrupt a connection renewed under the same credential.
	lease := f.plan(2, 1, password)
	lease.Access.ExpiresAtMs = time.Now().Add(300 * time.Millisecond).UnixMilli()
	applySnapshot(t, w, f.request(lease), control.ResultState_VERIFIED)
	refresh := f.plan(3, 1, password)
	refresh.Access.Upsert[0].ValidUntilMs = time.Now().Add(time.Second).UnixMilli()
	applySnapshot(t, w, f.request(refresh), control.ResultState_VERIFIED)
	time.Sleep(400 * time.Millisecond)
	_, err := fmt.Fprintf(tunnel, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", f.target)
	must(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(tunnel), nil)
	must(t, err)
	body, err := io.ReadAll(resp.Body)
	must(t, err)
	if string(body) != "live" {
		t.Fatal("tunnel did not survive refresh")
	}
	closed(t, tunnel, 2*time.Second)
	f.requestHTTP("GET", f.target, "test", http.StatusProxyAuthRequired).Close()
}

func TestFixedLengthHTTPBody(t *testing.T) {
	payload := strings.Repeat("hello", 8192)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/upload" || err != nil || string(body) != payload || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("origin received incorrect body or proxy credentials")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	w := f.open()
	applySnapshot(t, w, f.request(f.plan(1, 1, hash(t, "pass"))), control.ResultState_VERIFIED)
	c := dial(t, f.http)
	_, err := fmt.Fprintf(c, "POST http://%s/upload HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\nContent-Length: %d\r\n\r\n%s", f.target, f.target, base64.StdEncoding.EncodeToString([]byte("test:pass")), len(payload), payload)
	must(t, err)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	must(t, err)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
}
