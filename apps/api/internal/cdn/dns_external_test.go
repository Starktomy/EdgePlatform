package cdn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type dnsFixture struct {
	mu           sync.Mutex
	entries      []map[string]any
	writes       []string
	n            int
	failMutation bool
}

func (f *dnsFixture) provider(t *testing.T, kind string) dnsProvider {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var id, action string
		var next map[string]any
		send := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		switch kind {
		case "dnspod":
			if r.Method != "POST" || r.ParseForm() != nil || r.PostForm.Get("login_token") != "12,secret" || r.Header.Get("User-Agent") == "" {
				t.Error("bad DNSPod request")
				w.WriteHeader(400)
				return
			}
			p := r.PostForm
			if r.URL.Path == "/Domain.List" {
				if p.Get("offset") == "0" {
					fmt.Fprint(w, `{"status":{"code":"1"},"info":{"domain_total":"2"},"domains":[{"id":"41","name":"wrong.example.com"}]}`)
				} else {
					fmt.Fprint(w, `{"status":{"code":1},"info":{"domain_total":2},"domains":[{"id":42,"name":"example.com"}]}`)
				}
				return
			}
			if p.Get("domain_id") != "42" {
				t.Error("wrong DNSPod zone")
				w.WriteHeader(400)
				return
			}
			if r.URL.Path == "/Record.List" {
				offset, _ := strconv.Atoi(p.Get("offset"))
				send(map[string]any{"status": map[string]any{"code": "1"}, "domain": map[string]any{"id": "42", "name": "example.com"}, "info": map[string]any{"record_total": len(f.entries)}, "records": f.entries[offset:min(offset+2, len(f.entries))]})
				return
			}
			id = p.Get("record_id")
			action = map[string]string{"/Record.Create": "add", "/Record.Modify": "update", "/Record.Remove": "delete"}[r.URL.Path]
			if action != "delete" && p.Get("record_line") == "" {
				t.Error("missing DNSPod line")
			}
			next = map[string]any{"name": p.Get("sub_domain"), "line": p.Get("record_line"), "value": p.Get("value"), "type": p.Get("record_type"), "ttl": p.Get("ttl")}
		case "bunny":
			if r.Header.Get("AccessKey") != "test-key" {
				t.Error("bad Bunny key")
				w.WriteHeader(400)
				return
			}
			if r.URL.RequestURI() == "/dnszone/resolve?domain=example.com" {
				fmt.Fprint(w, `{"Id":42,"Domain":"example.com"}`)
				return
			}
			const base = "/dnszone/42/records"
			if !strings.HasPrefix(r.URL.Path, base) {
				t.Error("wrong Bunny zone")
				w.WriteHeader(400)
				return
			}
			if r.Method == "GET" {
				page, _ := strconv.Atoi(r.URL.Query().Get("page"))
				offset := (page - 1) * 2
				send(map[string]any{"Items": f.entries[offset:min(offset+2, len(f.entries))], "CurrentPage": page, "TotalItems": len(f.entries), "HasMoreItems": offset+2 < len(f.entries)})
				return
			}
			id = strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, base), "/")
			action = map[string]string{"PUT": "add", "POST": "update", "DELETE": "delete"}[r.Method]
			if action != "delete" && json.NewDecoder(r.Body).Decode(&next) != nil {
				t.Error("bad Bunny payload")
				w.WriteHeader(400)
				return
			}
		}
		if f.failMutation {
			w.WriteHeader(503)
			return
		}
		idKey := "id"
		if kind == "bunny" {
			idKey = "Id"
		}
		f.writes = append(f.writes, action+" "+id)
		if action == "add" && id == "" {
			f.n++
			next[idKey] = f.n
			f.entries = append(f.entries, next)
		} else {
			index := slices.IndexFunc(f.entries, func(m map[string]any) bool { return fmt.Sprint(m[idKey]) == id })
			if index < 0 || action != "delete" && action != "update" {
				t.Error("unexpected DNS mutation")
				w.WriteHeader(400)
				return
			}
			if action == "delete" {
				f.entries = slices.Delete(f.entries, index, index+1)
			} else {
				next[idKey] = f.entries[index][idKey]
				f.entries[index] = next
			}
		}
		if kind == "dnspod" {
			fmt.Fprint(w, `{"status":{"code":1}}`)
		} else {
			w.WriteHeader(204)
		}
	}))
	t.Cleanup(server.Close)
	if kind == "dnspod" {
		return &dnspodDNS{"12,secret", "example.com", server.URL, server.Client()}
	}
	return &bunnyDNS{"test-key", "example.com", server.URL, server.Client()}
}

func TestExternalDNSReconcilesByID(t *testing.T) {
	for _, kind := range []string{"dnspod", "bunny"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := &dnsFixture{entries: []map[string]any{}}
			p := f.provider(t, kind)
			replace := func(name string, ttl uint32, values ...string) {
				t.Helper()
				if err := p.Replace(ctx, name, "A", values, ttl); err != nil {
					t.Fatal(err)
				}
			}
			replace("example.com", 60, "192.0.2.1", "192.0.2.2")
			if f.entries[0]["name"] != "@" && f.entries[0]["Name"] != "" {
				t.Fatal("incorrect zone apex")
			}
			replace("www.example.com", 120, "192.0.2.3")
			replace("EXAMPLE.com.", 60, "192.0.2.2", "192.0.2.1")
			replace("example.com", 60, "192.0.2.2", "192.0.2.4")
			replace("example.com", 90, "192.0.2.2")
			replace("example.com", 90)
			if !slices.Equal(f.writes, []string{"add ", "add ", "add ", "update 1", "update 2", "delete 1", "delete 2"}) {
				t.Fatalf("writes %q", f.writes)
			}
			rr, err := p.Lookup(ctx, "www.example.com")
			if err != nil || len(rr) != 1 || rr[0].TTL != 120 || rr[0].Data[0] != "192.0.2.3" {
				t.Fatalf("unrelated host changed %v %v", rr, err)
			}
			if err = p.Replace(ctx, "wrongexample.com", "A", nil, 60); !errors.Is(err, ErrInvalid) {
				t.Fatal(err)
			}
			if kind == "dnspod" {
				f.entries[0]["line"] = "Europe"
			} else {
				f.entries[0]["SmartRoutingType"] = 2
				f.entries[0]["GeolocationLatitude"] = 40
				f.entries[0]["GeolocationLongitude"] = -80
			}
			if err = p.Replace(ctx, "www.example.com", "A", nil, 60); !errors.Is(err, ErrConflict) {
				t.Fatalf("special record changed %v", err)
			}
		})
	}
}

func TestExternalDNSChallengePreservesSiblings(t *testing.T) {
	for _, kind := range []string{"dnspod", "bunny"} {
		t.Run(kind, func(t *testing.T) {
			f := &dnsFixture{entries: []map[string]any{}}
			p := f.provider(t, kind)
			ctx := t.Context()
			const host = "_acme-challenge.example.com"
			if err := p.Replace(ctx, host, "A", []string{"192.0.2.10"}, 180); err != nil {
				t.Fatal(err)
			}
			if err := p.Replace(ctx, host, "TXT", []string{"owner"}, 120); err != nil {
				t.Fatal(err)
			}
			before, err := p.Lookup(ctx, host)
			if err != nil {
				t.Fatal(err)
			}
			for _, add := range []bool{true, true, false, false} {
				var wg sync.WaitGroup
				for _, token := range []string{"wildcard-token", "apex-token"} {
					wg.Go(func() {
						if err := p.ChallengeTXT(ctx, host, token, 60, add); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
			}
			after, err := p.Lookup(ctx, host)
			if err != nil || !reflect.DeepEqual(before, after) || len(f.writes) != 6 {
				t.Fatalf("challenge changed unrelated records %v %v %v %v", before, after, f.writes, err)
			}
		})
	}
}

func TestExternalDNSRejectsIncompleteResponses(t *testing.T) {
	for _, body := range []string{"", "null", "{}", strings.Repeat(" ", 2<<20) + "{}",
		`{"status":{"code":"6","message":"sensitive-provider-data"}}`,
		`{"status":{"code":"1"},"info":{"record_total":1},"records":[]}`,
		`{"CurrentPage":1,"TotalItems":1,"HasMoreItems":false,"Items":[]}`,
		`{"CurrentPage":1,"TotalItems":2,"HasMoreItems":true,"Items":[]}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/dnszone/resolve":
				fmt.Fprint(w, `{"Id":42,"Domain":"example.com"}`)
			case "/Domain.List":
				fmt.Fprint(w, `{"status":{"code":1},"domains":[{"id":"42","name":"example.com"}]}`)
			default:
				fmt.Fprint(w, body)
			}
		}))
		for _, p := range []dnsProvider{&bunnyDNS{"key", "example.com", server.URL, server.Client()}, &dnspodDNS{"12,secret", "example.com", server.URL, server.Client()}} {
			if _, err := p.Lookup(context.Background(), "example.com"); err == nil || strings.Contains(err.Error(), "sensitive-provider-data") {
				t.Errorf("unsafe provider response %v", err)
			}
		}
		server.Close()
	}
}

func TestDNSCredentialsFitEncryptedColumn(t *testing.T) {
	for _, in := range []struct{ provider, token string }{{"dnspod", ",secret"}, {"dnspod", "12,"}, {"dnspod", "id,secret"}, {"bunny", strings.Repeat("a", 460)}, {"cloudflare", strings.Repeat("&", 100)}} {
		raw, _ := json.Marshal(dnsCredentials{Token: in.token})
		if _, err := validateDNSCredentials(in.provider, raw); err == nil {
			t.Errorf("invalid %s credentials accepted", in.provider)
		}
	}
	if _, err := validateDNSCredentials("bunny", json.RawMessage(`{"token":"key","server":"192.0.2.1"}`)); err == nil {
		t.Error("mixed credentials accepted")
	}
}
