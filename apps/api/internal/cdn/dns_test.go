package cdn

import (
	"context"
	"encoding/json"
	"testing"
)

type fakeDNSProvider struct {
	records  []storedDNSRecord
	replaces int
}

func (f *fakeDNSProvider) Lookup(context.Context, string) ([]storedDNSRecord, error) {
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
		Credentials: json.RawMessage(`{"server":"192.0.2.1:53","key_name":"edge","key_secret":"test-secret","algorithm":"hmac-sha256"}`),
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
}
