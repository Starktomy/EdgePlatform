package cdn

// Integrations in this file intentionally use the providers' narrow DNS
// record APIs.  Credentials are stored encrypted by dns.go and are only
// materialized for the one bounded request which applies a change.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func secureDNSHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{TLSClientConfig: cloudflareTLSConfig()},
	}
}

// Keep one TLS policy for all HTTPS DNS providers.  In particular, a redirect
// to an HTTP endpoint or an unrelated host must never carry an API token.
func cloudflareTLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

type dnsPodStatus struct {
	Code    json.RawMessage `json:"code"`
	Message string          `json:"message"`
}

type dnsPodEnvelope struct {
	Status dnsPodStatus `json:"status"`
	Domain struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		Punycode string `json:"punycode"`
	} `json:"domain"`
	Domains []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Domain   string `json:"domain"`
		Punycode string `json:"punycode"`
	} `json:"domains"`
	Info struct {
		RecordTotal string `json:"record_total"`
	} `json:"info"`
	Records []dnsPodRecord `json:"records"`
	Record  struct {
		ID string `json:"id"`
	} `json:"record"`
}

type dnsPodRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	SubName string `json:"sub_domain"`
	Line    string `json:"line"`
	Type    string `json:"type"`
	TTL     string `json:"ttl"`
	Value   string `json:"value"`
}

type dnspodDNS struct {
	token      string
	zone       string
	baseURL    string
	httpClient *http.Client
}

func (d *dnspodDNS) api(ctx context.Context, action string, values url.Values, out *dnsPodEnvelope) error {
	if d.httpClient == nil {
		d.httpClient = secureDNSHTTPClient()
	}
	if values == nil {
		values = make(url.Values)
	}
	values.Set("login_token", d.token)
	values.Set("format", "json")
	values.Set("error_on_empty", "no")
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(d.baseURL, "/")+"/"+action, strings.NewReader(values.Encode()))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", "edge-platform/1.0 (dns@edge.local)")
	response, err := d.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return err
	}
	var envelope dnsPodEnvelope
	if json.Unmarshal(raw, &envelope) != nil {
		return errors.New("dnspod returned invalid JSON")
	}
	code := strings.Trim(string(envelope.Status.Code), "\"")
	if response.StatusCode < 200 || response.StatusCode >= 300 || code != "1" {
		if envelope.Status.Message == "" {
			envelope.Status.Message = "request rejected"
		}
		return fmt.Errorf("dnspod API rejected request: %s", envelope.Status.Message)
	}
	if out != nil {
		*out = envelope
	}
	return nil
}

func (d *dnspodDNS) zoneID(ctx context.Context) (string, error) {
	var envelope dnsPodEnvelope
	if err := d.api(ctx, "Domain.List", url.Values{"keyword": {d.zone}, "length": {"500"}}, &envelope); err != nil {
		return "", err
	}
	for _, item := range envelope.Domains {
		name := item.Name
		if name == "" {
			name = item.Domain
		}
		if name == "" {
			name = item.Punycode
		}
		if strings.EqualFold(strings.TrimSuffix(name, "."), d.zone) && item.ID != "" {
			return item.ID, nil
		}
	}
	return "", errors.New("dnspod zone unavailable")
}

func dnsPodSubName(name, zone string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if name == zone {
		return "@"
	}
	return strings.TrimSuffix(name, "."+zone)
}

func (d *dnspodDNS) listRecords(ctx context.Context, zoneID string) ([]dnsPodRecord, error) {
	all := make([]dnsPodRecord, 0)
	for offset := 0; offset < 10000; {
		var envelope dnsPodEnvelope
		if err := d.api(ctx, "Record.List", url.Values{
			"domain_id": {zoneID}, "offset": {strconv.Itoa(offset)}, "length": {"500"},
		}, &envelope); err != nil {
			return nil, err
		}
		all = append(all, envelope.Records...)
		if len(envelope.Records) < 500 {
			return all, nil
		}
		offset += len(envelope.Records)
	}
	return nil, errors.New("dnspod record list exceeds safety limit")
}

func (d *dnspodDNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	zoneID, err := d.zoneID(ctx)
	if err != nil {
		return nil, err
	}
	records, err := d.listRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	want := dnsPodSubName(name, d.zone)
	out := make([]storedDNSRecord, 0)
	for _, record := range records {
		if !strings.EqualFold(record.SubName, want) && !(want == "@" && record.SubName == "") {
			continue
		}
		ttl, parseErr := strconv.ParseUint(record.TTL, 10, 32)
		if parseErr != nil {
			return nil, errors.New("dnspod returned invalid TTL")
		}
		out = append(out, storedDNSRecord{Name: name, Type: strings.ToUpper(record.Type), TTL: uint32(ttl), Data: []string{record.Value}})
	}
	return out, nil
}

func (d *dnspodDNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	zoneID, err := d.zoneID(ctx)
	if err != nil {
		return err
	}
	records, err := d.listRecords(ctx, zoneID)
	if err != nil {
		return err
	}
	want := dnsPodSubName(name, d.zone)
	targets := make([]dnsPodRecord, 0)
	for _, record := range records {
		if !strings.EqualFold(record.SubName, want) && !(want == "@" && record.SubName == "") {
			continue
		}
		if strings.EqualFold(record.Type, kind) {
			if record.Line != "" && !strings.EqualFold(record.Line, "default") {
				return ErrConflict
			}
			targets = append(targets, record)
		}
	}
	for index, value := range values {
		params := url.Values{"domain_id": {zoneID}, "sub_domain": {want}, "record_type": {kind}, "record_line": {"default"}, "value": {value}, "ttl": {strconv.FormatUint(uint64(ttl), 10)}}
		if index < len(targets) {
			params.Set("record_id", targets[index].ID)
			if err := d.api(ctx, "Record.Modify", params, nil); err != nil {
				return err
			}
		} else if err := d.api(ctx, "Record.Create", params, nil); err != nil {
			return err
		}
	}
	for _, record := range targets[len(values):] {
		if err := d.api(ctx, "Record.Remove", url.Values{"domain_id": {zoneID}, "record_id": {record.ID}}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (d *dnspodDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	existing, err := d.Lookup(ctx, name)
	if err != nil {
		return err
	}
	values := make([]string, 0, len(existing)+1)
	for _, record := range existing {
		for _, item := range record.Data {
			if item != value {
				values = append(values, item)
			}
		}
	}
	if add {
		values = append(values, value)
	}
	// Replace accepts an empty set for normal record updates. DNSPod has no
	// special challenge endpoint, so deleting the final TXT record is safe.
	if len(values) == 0 {
		zoneID, zoneErr := d.zoneID(ctx)
		if zoneErr != nil {
			return zoneErr
		}
		records, listErr := d.listRecords(ctx, zoneID)
		if listErr != nil {
			return listErr
		}
		want := dnsPodSubName(name, d.zone)
		for _, record := range records {
			if strings.EqualFold(record.Type, "TXT") && (strings.EqualFold(record.SubName, want) || want == "@" && record.SubName == "") {
				if err := d.api(ctx, "Record.Remove", url.Values{"domain_id": {zoneID}, "record_id": {record.ID}}, nil); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return d.Replace(ctx, name, "TXT", values, ttl)
}

type bunnyDNS struct {
	token      string
	zone       string
	baseURL    string
	httpClient *http.Client
}

type bunnyEnvelope struct {
	Items       []bunnyRecord `json:"Items"`
	CurrentPage int           `json:"CurrentPage"`
	HasMore     bool          `json:"HasMoreItems"`
}

type bunnyZone struct {
	ID     int64  `json:"Id"`
	Domain string `json:"Domain"`
}

type bunnyRecord struct {
	ID    int64  `json:"Id"`
	Type  int    `json:"Type"`
	TTL   uint32 `json:"Ttl"`
	Value string `json:"Value"`
	Name  string `json:"Name"`
}

func (b *bunnyDNS) api(ctx context.Context, method, path string, body any, out any) error {
	if b.httpClient == nil {
		b.httpClient = secureDNSHTTPClient()
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(b.baseURL, "/")+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("AccessKey", b.token)
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := b.httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("bunny DNS API rejected request: HTTP %d", response.StatusCode)
	}
	if out != nil && len(raw) != 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return errors.New("bunny DNS API returned invalid JSON")
		}
	}
	return nil
}

func (b *bunnyDNS) zoneID(ctx context.Context) (int64, error) {
	var envelope struct {
		Items []bunnyZone `json:"Items"`
	}
	query := "?page=1&perPage=1000&search=" + url.QueryEscape(b.zone)
	if err := b.api(ctx, http.MethodGet, "/dnszone"+query, nil, &envelope); err != nil {
		return 0, err
	}
	for _, zone := range envelope.Items {
		if strings.EqualFold(strings.TrimSuffix(zone.Domain, "."), b.zone) && zone.ID > 0 {
			return zone.ID, nil
		}
	}
	return 0, errors.New("bunny DNS zone unavailable")
}

func bunnyRecordType(kind string) (int, bool) {
	mapType := map[string]int{"A": 0, "AAAA": 1, "CNAME": 2, "TXT": 3}
	value, ok := mapType[kind]
	return value, ok
}

func bunnyRecordName(name, zone string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if name == zone {
		return "@"
	}
	return strings.TrimSuffix(name, "."+zone)
}

func bunnyFullRecordName(name, zone string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || name == "@" {
		return zone
	}
	if strings.HasSuffix(name, "."+zone) || name == zone {
		return name
	}
	return name + "." + zone
}

func (b *bunnyDNS) listRecords(ctx context.Context, zoneID int64) ([]bunnyRecord, error) {
	all := make([]bunnyRecord, 0)
	for page := 1; page <= 100; page++ {
		var envelope bunnyEnvelope
		path := fmt.Sprintf("/dnszone/%d/records?page=%d&perPage=1000", zoneID, page)
		if err := b.api(ctx, http.MethodGet, path, nil, &envelope); err != nil {
			return nil, err
		}
		all = append(all, envelope.Items...)
		if !envelope.HasMore || len(envelope.Items) == 0 {
			return all, nil
		}
	}
	return nil, errors.New("bunny DNS record list exceeds safety limit")
}

func (b *bunnyDNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	zoneID, err := b.zoneID(ctx)
	if err != nil {
		return nil, err
	}
	records, err := b.listRecords(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	want := strings.ToLower(strings.TrimSuffix(name, "."))
	out := make([]storedDNSRecord, 0)
	for _, record := range records {
		kind := map[int]string{0: "A", 1: "AAAA", 2: "CNAME", 3: "TXT"}[record.Type]
		if kind == "" || !strings.EqualFold(bunnyFullRecordName(record.Name, b.zone), want) {
			continue
		}
		out = append(out, storedDNSRecord{Name: name, Type: kind, TTL: record.TTL, Data: []string{record.Value}})
	}
	return out, nil
}

func (b *bunnyDNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	zoneID, err := b.zoneID(ctx)
	if err != nil {
		return err
	}
	typeID, ok := bunnyRecordType(kind)
	if !ok {
		return ErrInvalid
	}
	records, err := b.listRecords(ctx, zoneID)
	if err != nil {
		return err
	}
	want := strings.ToLower(strings.TrimSuffix(name, "."))
	targets := make([]bunnyRecord, 0)
	for _, record := range records {
		if record.Type == typeID && strings.EqualFold(bunnyFullRecordName(record.Name, b.zone), want) {
			targets = append(targets, record)
		}
	}
	relative := bunnyRecordName(name, b.zone)
	for index, value := range values {
		payload := map[string]any{"Type": typeID, "Name": relative, "Value": value, "Ttl": ttl}
		if index < len(targets) {
			path := fmt.Sprintf("/dnszone/%d/records/%d", zoneID, targets[index].ID)
			if err := b.api(ctx, http.MethodPost, path, payload, nil); err != nil {
				return err
			}
		} else if err := b.api(ctx, http.MethodPut, fmt.Sprintf("/dnszone/%d/records", zoneID), payload, nil); err != nil {
			return err
		}
	}
	for _, record := range targets[len(values):] {
		if err := b.api(ctx, http.MethodDelete, fmt.Sprintf("/dnszone/%d/records/%d", zoneID, record.ID), nil, nil); err != nil {
			return err
		}
	}
	return nil
}

func (b *bunnyDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	existing, err := b.Lookup(ctx, name)
	if err != nil {
		return err
	}
	values := make([]string, 0, len(existing)+1)
	for _, record := range existing {
		for _, item := range record.Data {
			if item != value {
				values = append(values, item)
			}
		}
	}
	if add {
		values = append(values, value)
	}
	return b.Replace(ctx, name, "TXT", values, ttl)
}
