package cdn

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

type fakeDNSProvider struct {
	records  []storedDNSRecord
	lookups  int
	replaces int
}

func (f *fakeDNSProvider) Lookup(context.Context, string) ([]storedDNSRecord, error) {
	f.lookups++
	return append([]storedDNSRecord(nil), f.records...), nil
}

func (f *fakeDNSProvider) Replace(_ context.Context, name, kind string, values []string, ttl uint32) error {
	f.records = []storedDNSRecord{{Name: name, Type: kind, TTL: ttl, Data: append([]string(nil), values...)}}
	f.replaces++
	return nil
}

func TestDNSCredentialSealingAndSafeRecordValidation(t *testing.T) {
	service := &Service{secret: []byte("01234567890123456789012345678901")}
	connection := []byte("0123456789abcdef")
	credentials := dnsCredentials{Token: "secret-token", Server: "192.0.2.1:53", KeyName: "edge", KeySecret: "secret", Algorithm: "hmac-sha256"}
	sealed, err := service.sealDNS(connection, credentials)
	if err != nil || string(sealed) == credentials.Token {
		t.Fatal("failed to seal DNS credentials")
	}
	opened, err := service.openDNS(connection, sealed)
	if err != nil || opened.Token != credentials.Token || opened.KeySecret != credentials.KeySecret {
		t.Fatalf("opened credentials = %+v, %v", opened, err)
	}
	if _, err = service.openDNS([]byte("fedcba9876543210"), sealed); err == nil {
		t.Fatal("DNS credentials opened for another connection")
	}
	if _, err = validateDNSCredentials("cloudflare", json.RawMessage(`{"token":"ok","unknown":true}`)); err != ErrInvalid {
		t.Fatalf("unknown credential field accepted: %v", err)
	}
	if _, err = validateDNSCredentials("dnspod", json.RawMessage(`{"token":"123,secret"}`)); err != nil {
		t.Fatalf("DNSPod token rejected: %v", err)
	}
	if _, err = validateDNSCredentials("dnspod", json.RawMessage(`{"token":"missing-comma"}`)); err != ErrInvalid {
		t.Fatalf("malformed DNSPod token accepted: %v", err)
	}
	if _, err = validateDNSCredentials("bunny", json.RawMessage(`{"token":"access-key"}`)); err != nil {
		t.Fatalf("Bunny token rejected: %v", err)
	}
	if _, err = normalizeManagedRecordName("evil.example", "site.example", "TXT", "example"); err != ErrConflict {
		t.Fatalf("unmanaged name accepted: %v", err)
	}
	values, err := normalizeDNSValues("A", []string{"203.0.113.2", "203.0.113.2"}, "example")
	if err != nil || len(values) != 1 {
		t.Fatalf("normalized A values = %v, %v", values, err)
	}
	if _, err = normalizeDNSValues("A", []string{"10.0.0.1"}, "example"); err != ErrInvalid {
		t.Fatalf("private destination accepted: %v", err)
	}
}

func TestManagedDNSChangeIsAppliedAndReplayed(t *testing.T) {
	f := newFixture(t)
	f.svc = NewWithSecret(f.db, f.resolver, []byte("01234567890123456789012345678901"))
	provider := &fakeDNSProvider{}
	f.svc.providers = func(string, string, dnsCredentials) (dnsProvider, error) { return provider, nil }
	site := f.verifiedSite("dns-site", "dns.example", origin(18092))
	connection, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "dns-connect", DNSConnectionInput{
		Zone: "dns.example", Provider: "rfc2136",
		Credentials: json.RawMessage(`{"server":"93.184.216.2:53","key_name":"edge","key_secret":"dGVzdC1zZWNyZXQ=","algorithm":"hmac-sha256"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	change, err := f.svc.ApplyDNSRecord(f.ctx, f.actor, f.project, connection.ID, "dns-change", DNSRecordInput{
		ClaimID: site.Challenge.ClaimID, Name: "_acme-challenge.dns.example", Type: "TXT", Values: []string{"verification-value"}, TTL: 60,
	})
	if err != nil || change.State != "applied" || len(change.After) != 1 || provider.replaces != 1 {
		t.Fatalf("DNS change = %+v, provider=%+v, err=%v", change, provider, err)
	}
	replay, err := f.svc.ApplyDNSRecord(f.ctx, f.actor, f.project, connection.ID, "dns-change", DNSRecordInput{
		ClaimID: site.Challenge.ClaimID, Name: "_acme-challenge.dns.example", Type: "TXT", Values: []string{"verification-value"}, TTL: 60,
	})
	if err != nil || replay.ID != change.ID || provider.replaces != 1 {
		t.Fatalf("DNS replay = %+v, replaces=%d, err=%v", replay, provider.replaces, err)
	}

	input := DNSRecordInput{ClaimID: site.Challenge.ClaimID, Name: "_acme-challenge.dns.example.", Type: "txt", Values: []string{"verification-value"}, TTL: 120}
	if _, err := f.svc.ApplyDNSRecord(f.ctx, f.actor, f.project, connection.ID, "dns-change", input); err != ErrConflict {
		t.Fatalf("conflicting TTL returned %v", err)
	}
	for i, value := range []string{"second", "verification-value"} {
		input.Values = []string{value}
		if _, err := f.svc.ApplyDNSRecord(f.ctx, f.actor, f.project, connection.ID, []string{"dns-change-2", "dns-change-3"}[i], input); err != nil {
			t.Fatal(err)
		}
	}
	if provider.replaces != 3 || provider.records[0].TTL != 120 {
		t.Fatalf("A to B to A not applied %#v", provider)
	}
	total := provider.lookups
	credentials := DNSConnectionInput{Zone: "dns.example", Provider: "rfc2136", Credentials: json.RawMessage(`{"server":"93.184.216.2:53","key_name":"edge","key_secret":"dGVzdC1zZWNyZXQ=","algorithm":"hmac-sha256"}`)}
	if _, err := f.svc.CreateDNSConnection(f.ctx, f.actor, f.project, "dns-connect", credentials); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateDNSConnection(f.ctx, "00112233445566778899aabbccddeeff", f.project, "dns-other", credentials); err == nil {
		t.Fatal("unauthorized connection")
	}
	if total != provider.lookups {
		t.Fatal("replay or unauthorized call probed DNS")
	}
}

func TestDNSRejectsUnmanagedNameAndNonPublicUpdateServer(t *testing.T) {
	for _, server := range []string{"127.0.0.1:53", "localhost:53", "[::ffff:10.0.0.1]:53", "[::1]:53", "169.254.169.254", "100.100.100.200", "192.0.2.1:443", "192.0.2.1:53", "[2001:db8::1]:53", "[2002::1]:53", "[fe80::1%eth0]:53"} {
		raw, _ := json.Marshal(dnsCredentials{Server: server, KeyName: "edge", KeySecret: "dGVzdA=="})
		if _, err := validateDNSCredentials("rfc2136", raw); err == nil {
			t.Errorf("accepted %s", server)
		}
	}
	for _, name := range []string{"x.example", "x.example.other.example", "_acme-challenge.x.example"} {
		if _, err := normalizeManagedRecordName(name, "x.example", "TXT", "other.example"); err == nil {
			t.Errorf("accepted out of zone name %s", name)
		}
	}
}

func (f *fakeDNSProvider) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	var values []string
	for _, rr := range f.records {
		if rr.Name != name || rr.Type != "TXT" {
			continue
		}
		ttl = rr.TTL
		for _, v := range rr.Data {
			if v != value {
				values = append(values, v)
			}
		}
	}
	if add && !slices.Contains(values, value) {
		values = append(values, value)
	}
	return f.Replace(ctx, name, "TXT", values, ttl)
}
