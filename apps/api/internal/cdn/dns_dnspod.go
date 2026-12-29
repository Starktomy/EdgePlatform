package cdn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// The international API returns numeric fields both as integers and as
// decimal strings. json.Number accepts either without a float conversion.
type dnsPodZone struct {
	ID       json.Number `json:"id"`
	Name     string      `json:"name"`
	Punycode string      `json:"punycode"`
}
type dnsPodEnvelope struct {
	Status struct {
		Code json.Number `json:"code"`
	} `json:"status"`
	Domain  dnsPodZone   `json:"domain"`
	Domains []dnsPodZone `json:"domains"`
	Info    struct {
		RecordTotal json.Number `json:"record_total"`
		DomainTotal json.Number `json:"domain_total"`
	} `json:"info"`
	Records []struct {
		ID      json.Number `json:"id"`
		Name    string      `json:"name"`
		SubName string      `json:"sub_domain"`
		Line    string      `json:"line"`
		Type    string      `json:"type"`
		TTL     json.Number `json:"ttl"`
		Enabled json.Number `json:"enabled"`
		Status  string      `json:"status"`
		Value   string      `json:"value"`
	} `json:"records"`
}

type dnspodDNS struct {
	token, zone, baseURL string
	httpClient           *http.Client
}

func (d *dnspodDNS) api(ctx context.Context, action string, values url.Values, out *dnsPodEnvelope) error {
	values.Set("login_token", d.token)
	values.Set("format", "json")
	values.Set("error_on_empty", "no")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(d.baseURL, "/")+"/"+action, strings.NewReader(values.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "EdgePlatform/1.0 (dns@edge.local)")
	if out == nil {
		out = new(dnsPodEnvelope)
	}
	if err = dnsRequest(d.httpClient, req, out); err != nil {
		return err
	}
	if out.Status.Code != "1" {
		return errors.New("DNSPod rejected DNS operation")
	}
	return nil
}

func (z dnsPodZone) matches(zone string) bool {
	name := z.Name
	if z.Punycode != "" {
		name = z.Punycode
	}
	return strings.EqualFold(strings.TrimSuffix(name, "."), zone)
}

func (d *dnspodDNS) zoneID(ctx context.Context) (string, error) {
	for offset := 0; offset < 10000; {
		var result dnsPodEnvelope
		if err := d.api(ctx, "Domain.List", url.Values{"offset": {strconv.Itoa(offset)}, "length": {"500"}}, &result); err != nil {
			return "", err
		}
		for _, z := range result.Domains {
			if id, err := z.ID.Int64(); err == nil && id > 0 && z.matches(d.zone) {
				return z.ID.String(), nil
			}
		}
		offset += len(result.Domains)
		total, err := result.Info.DomainTotal.Int64()
		if len(result.Domains) == 0 || err == nil && int64(offset) >= total || err != nil && len(result.Domains) < 500 {
			break
		}
	}
	return "", errors.New("DNSPod zone unavailable")
}

func (d *dnspodDNS) records(ctx context.Context, name string) (externalRecords, error) {
	var set externalRecords
	relative, err := relativeDNSName(name, d.zone, "@")
	if err != nil {
		return set, err
	}
	zone, err := d.zoneID(ctx)
	if err != nil {
		return set, err
	}
	seen := make(map[json.Number]bool)
	var total int64
	for offset := 0; ; {
		var result dnsPodEnvelope
		if err = d.api(ctx, "Record.List", url.Values{"domain_id": {zone}, "offset": {strconv.Itoa(offset)}, "length": {"500"}}, &result); err != nil {
			return set, err
		}
		count, err := result.Info.RecordTotal.Int64()
		if err != nil || count > 10000 || result.Records == nil ||
			result.Domain.ID != "" && result.Domain.ID.String() != zone || result.Domain.Name != "" && !result.Domain.matches(d.zone) {
			return set, errDNSResponse
		}
		if offset > 0 && count != total {
			return set, errDNSPageDrift
		}
		total = count
		for _, rr := range result.Records {
			id, err := rr.ID.Int64()
			if err != nil || id <= 0 || seen[rr.ID] {
				return set, errDNSResponse
			}
			seen[rr.ID] = true
			if rr.Name == "" {
				rr.Name = rr.SubName
			}
			if rr.Name == "" || rr.Type == "" {
				return set, errDNSResponse
			}
			if !strings.EqualFold(rr.Name, relative) {
				continue
			}
			ttl, err := strconv.ParseUint(rr.TTL.String(), 10, 32)
			if err != nil {
				return set, errDNSResponse
			}
			scope := dnsScope{}
			if !strings.EqualFold(rr.Line, "Default") && rr.Line != "默认" {
				scope.line = strings.ToLower(rr.Line)
			}
			special := rr.Line == "" || rr.Enabled == "0" || strings.EqualFold(rr.Status, "disabled")
			set.records = append(set.records, externalRecord{id: rr.ID.String(), kind: strings.ToUpper(rr.Type), value: rr.Value, ttl: uint32(ttl), scope: scope, protected: special})
		}
		offset += len(result.Records)
		if int64(offset) == total {
			break
		}
		if int64(offset) > total || len(result.Records) == 0 {
			return set, errDNSResponse
		}
	}
	set.write = func(ctx context.Context, rule *GeoRule, id, kind, value string, ttl uint32) error {
		if value == "" {
			return d.api(ctx, "Record.Remove", url.Values{"domain_id": {zone}, "record_id": {id}}, nil)
		}
		line := "default"
		if rule != nil {
			line = rule.Line
		}
		params := url.Values{"domain_id": {zone}, "sub_domain": {relative}, "record_type": {kind}, "record_line": {line}, "value": {value}, "ttl": {strconv.FormatUint(uint64(ttl), 10)}}
		if id == "" {
			return d.api(ctx, "Record.Create", params, nil)
		}
		params.Set("record_id", id)
		return d.api(ctx, "Record.Modify", params, nil)
	}
	return set, nil
}

func (d *dnspodDNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	set, err := readDNSRecords(ctx, name, d.records)
	if err != nil {
		return nil, err
	}
	return set.lookup(name), nil
}

func (d *dnspodDNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	set, err := readDNSRecords(ctx, name, d.records)
	if err != nil {
		return err
	}
	return set.replace(ctx, kind, values, ttl)
}

func (d *dnspodDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	set, err := readDNSRecords(ctx, name, d.records)
	if err != nil {
		return err
	}
	return set.challenge(ctx, value, ttl, add)
}
