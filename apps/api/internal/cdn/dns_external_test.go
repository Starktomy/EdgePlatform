package cdn

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDNSPodProviderUsesScopedDefaultLineAndPreservesChallengeTXT(t *testing.T) {
	type request struct {
		action string
		form   url.Values
	}
	var requests []request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("User-Agent") == "" || r.Header.Get("Authorization") != "" {
			t.Fatalf("unexpected DNSPod request: %s %s", r.Method, r.Header)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, request{action: strings.TrimPrefix(r.URL.Path, "/"), form: r.PostForm})
		w.Header().Set("Content-Type", "application/json")
		action := strings.TrimPrefix(r.URL.Path, "/")
		switch action {
		case "Domain.List":
			_, _ = w.Write([]byte(`{"status":{"code":"1"},"domains":[{"id":"42","name":"example.com"}]}`))
		case "Record.List":
			_, _ = w.Write([]byte(`{"status":{"code":"1"},"records":[{"id":"7","sub_domain":"_acme-challenge","line":"Default","type":"TXT","ttl":"60","value":"owner"},{"id":"8","sub_domain":"_acme-challenge","line":"Default","type":"TXT","ttl":"60","value":"old"}]}`))
		case "Record.Modify", "Record.Create", "Record.Remove":
			_, _ = w.Write([]byte(`{"status":{"code":"1"},"record":{"id":"9"}}`))
		default:
			t.Fatalf("unexpected DNSPod action %s", action)
		}
	}))
	defer server.Close()
	provider := &dnspodDNS{token: "12,secret", zone: "example.com", baseURL: server.URL, httpClient: server.Client()}
	records, err := provider.Lookup(context.Background(), "_acme-challenge.example.com")
	if err != nil || len(records) != 2 || records[0].Data[0] != "owner" {
		t.Fatalf("lookup = %#v, %v", records, err)
	}
	if err := provider.Replace(context.Background(), "_acme-challenge.example.com", "TXT", []string{"new", "second"}, 120); err != nil {
		t.Fatal(err)
	}
	for _, item := range requests {
		if item.action == "Record.Modify" && item.form.Get("record_line") != "default" {
			t.Fatalf("DNSPod update did not use the default line: %v", item.form)
		}
		if item.form.Get("login_token") != "12,secret" {
			t.Fatalf("DNSPod token missing from request: %v", item.form)
		}
	}
}

func TestBunnyProviderReplacesOnlySupportedRecordKinds(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("AccessKey") != "bunny-token" {
			t.Fatalf("missing Bunny access key")
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dnszone":
			_, _ = w.Write([]byte(`{"Items":[{"Id":99,"Domain":"example.com"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/dnszone/99/records":
			_, _ = w.Write([]byte(`{"Items":[{"Id":1,"Type":3,"Ttl":60,"Value":"old","Name":"_acme-challenge"},{"Id":2,"Type":3,"Ttl":60,"Value":"keep","Name":"_acme-challenge"}],"HasMoreItems":false}`))
		case r.Method == http.MethodPost && (r.URL.Path == "/dnszone/99/records/1" || r.URL.Path == "/dnszone/99/records/2"):
			var payload map[string]any
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || (r.URL.Path == "/dnszone/99/records/1" && payload["Value"] != "new") {
				t.Fatalf("unexpected Bunny update payload: %#v, %v", payload, err)
			}
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPut && r.URL.Path == "/dnszone/99/records":
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Fatalf("unexpected Bunny request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()
	provider := &bunnyDNS{token: "bunny-token", zone: "example.com", baseURL: server.URL, httpClient: server.Client()}
	if err := provider.Replace(context.Background(), "_acme-challenge.example.com", "TXT", []string{"new", "added"}, 120); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 {
		t.Fatalf("Bunny calls = %v", calls)
	}
}
