package cdn

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func secureDNSHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, IdleConnTimeout: 30 * time.Second},
	}
}

var providerHTTP = secureDNSHTTPClient()
var errDNSResponse = errors.New("invalid DNS provider response")

// Never expose a provider error body or a request URL to a tenant.
func dnsRequest(client *http.Client, req *http.Request, out any) error {
	if client == nil {
		client = providerHTTP
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("DNS provider unavailable")
	}
	defer resp.Body.Close()
	const maxSize = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(raw) > maxSize || resp.StatusCode/100 != 2 {
		return errDNSResponse
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return errDNSResponse
	}
	return nil
}

func relativeDNSName(name, zone, root string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !withinDNSZone(name, zone) || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return "", ErrInvalid
	}
	if name == zone {
		return root, nil
	}
	return strings.TrimSuffix(name, "."+zone), nil
}

// externalRecord retains the provider ID so changes never depend on list order.
type externalRecord struct {
	id, kind, value string
	ttl             uint32
	protected       bool
	scope           dnsScope
}

type externalRecords struct {
	records []externalRecord
	rule    *GeoRule
	// An empty ID adds a record. An empty value removes the specified ID.
	write func(ctx context.Context, rule *GeoRule, id, kind, value string, ttl uint32) error
}

func (r externalRecords) lookup(name string) []storedDNSRecord {
	out := make([]storedDNSRecord, 0, len(r.records))
	for _, rr := range r.records {
		out = append(out, storedDNSRecord{Name: name, Type: rr.kind, TTL: rr.ttl, Data: []string{rr.value}})
	}
	return out
}

func recordKey(kind, value string) string {
	switch kind {
	case "A", "AAAA":
		if addr, err := netip.ParseAddr(value); err == nil {
			return addr.String()
		}
	case "CNAME":
		return strings.ToLower(strings.TrimSuffix(value, "."))
	}
	return value
}

func (r externalRecords) replace(ctx context.Context, kind string, values []string, ttl uint32) error {
	wanted := make(map[string]string, len(values))
	for _, v := range values {
		if v == "" {
			return ErrInvalid
		}
		wanted[recordKey(kind, v)] = v
	}
	var spare, refresh []externalRecord
	for _, rr := range r.records {
		if rr.kind != kind {
			continue
		}
		if rr.protected || rr.scope != r.rule.scope() {
			return ErrConflict
		}
		key := recordKey(kind, rr.value)
		if _, ok := wanted[key]; !ok {
			spare = append(spare, rr)
			continue
		}
		delete(wanted, key)
		if rr.ttl != ttl {
			refresh = append(refresh, rr)
		}
	}
	for _, rr := range refresh {
		if err := r.write(ctx, r.rule, rr.id, kind, rr.value, ttl); err != nil {
			return err
		}
	}
	for _, v := range values {
		key := recordKey(kind, v)
		if _, ok := wanted[key]; !ok {
			continue
		}
		delete(wanted, key)
		var id string
		if len(spare) > 0 {
			id = spare[0].id
			spare = spare[1:]
		}
		if err := r.write(ctx, r.rule, id, kind, v, ttl); err != nil {
			return err
		}
	}
	for _, rr := range spare {
		if err := r.write(ctx, r.rule, rr.id, kind, "", 0); err != nil {
			return err
		}
	}
	return nil
}

// ACME authorizations for the wildcard and base domain can overlap. Never
// write back the whole RRset or change the TTL of a sibling authorization.
func (r externalRecords) challenge(ctx context.Context, value string, ttl uint32, add bool) error {
	if value == "" {
		return ErrInvalid
	}
	for _, rr := range r.records {
		if rr.kind != "TXT" || rr.value != value || rr.protected || rr.scope != (dnsScope{}) {
			continue
		}
		if add {
			return nil
		}
		if err := r.write(ctx, r.rule, rr.id, "TXT", "", 0); err != nil {
			return err
		}
	}
	if add {
		return r.write(ctx, r.rule, "", "TXT", value, ttl)
	}
	return nil
}

var errDNSPageDrift = errors.New("DNS record count changed during pagination")

// A parallel ACME challenge can change the total between pages. Only retry
// reads, and never apply a mutation using the partial set.
func readDNSRecords(ctx context.Context, name string, list func(context.Context, string) (externalRecords, error)) (externalRecords, error) {
	set, err := list(ctx, name)
	if errors.Is(err, errDNSPageDrift) {
		return list(ctx, name)
	}
	return set, err
}
