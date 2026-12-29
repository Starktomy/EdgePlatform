package cdn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type bunnyDNS struct {
	token, zone, baseURL string
	httpClient           *http.Client
}

type bunnyEnvelope struct {
	Items []struct {
		ID                                        int64 `json:"Id"`
		Type                                      *int
		TTL                                       uint32 `json:"Ttl"`
		Value                                     string
		Name                                      *string
		Disabled, Accelerated, AutoSslIssuance    bool
		SmartRoutingType, MonitorType             int
		GeolocationLatitude, GeolocationLongitude *float64
	}
	CurrentPage  int
	TotalItems   *int
	HasMoreItems *bool
}

func (b *bunnyDNS) api(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(b.baseURL, "/")+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("AccessKey", b.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return dnsRequest(b.httpClient, req, out)
}

var bunnyTypes = map[string]int{"A": 0, "AAAA": 1, "CNAME": 2, "TXT": 3}

func (b *bunnyDNS) records(ctx context.Context, name string) (externalRecords, error) {
	var set externalRecords
	relative, err := relativeDNSName(name, b.zone, "")
	if err != nil {
		return set, err
	}
	var zone struct {
		ID     int64 `json:"Id"`
		Domain string
	}
	if err = b.api(ctx, http.MethodGet, "/dnszone/resolve?domain="+url.QueryEscape(b.zone), nil, &zone); err != nil {
		return set, err
	}
	if zone.ID <= 0 || !strings.EqualFold(strings.TrimSuffix(zone.Domain, "."), b.zone) {
		return set, errDNSResponse
	}
	base := fmt.Sprintf("/dnszone/%d/records", zone.ID)
	seen := make(map[int64]bool)
	var total int
	for page := 1; ; page++ {
		var result bunnyEnvelope
		if err = b.api(ctx, http.MethodGet, fmt.Sprintf("%s?page=%d&perPage=1000", base, page), nil, &result); err != nil {
			return set, err
		}
		if result.Items == nil || result.CurrentPage != page || result.TotalItems == nil || result.HasMoreItems == nil || *result.TotalItems > 10000 {
			return set, errDNSResponse
		}
		if page > 1 && *result.TotalItems != total {
			return set, errDNSPageDrift
		}
		total = *result.TotalItems
		for _, rr := range result.Items {
			if rr.ID <= 0 || seen[rr.ID] || rr.Name == nil || rr.Type == nil {
				return set, errDNSResponse
			}
			seen[rr.ID] = true
			if !strings.EqualFold(*rr.Name, relative) && !(relative == "" && *rr.Name == "@") {
				continue
			}
			for kind, id := range bunnyTypes {
				if id != *rr.Type {
					continue
				}
				scope := dnsScope{}
				special := rr.Disabled || rr.Accelerated || rr.AutoSslIssuance || rr.MonitorType != 0
				switch rr.SmartRoutingType {
				case 0:
				case 2:
					if rr.GeolocationLatitude == nil || rr.GeolocationLongitude == nil {
						return set, errDNSResponse
					}
					scope = geoScope(*rr.GeolocationLatitude, *rr.GeolocationLongitude)
				default:
					special = true
				}
				set.records = append(set.records, externalRecord{id: strconv.FormatInt(rr.ID, 10), kind: kind, ttl: rr.TTL, value: rr.Value, scope: scope, protected: special})
			}
		}
		if !*result.HasMoreItems && len(seen) == total {
			break
		}
		if !*result.HasMoreItems || len(seen) >= total || len(result.Items) == 0 || page >= 100 {
			return set, errDNSResponse
		}
	}
	set.write = func(ctx context.Context, rule *GeoRule, id, kind, value string, ttl uint32) error {
		if value == "" {
			return b.api(ctx, http.MethodDelete, base+"/"+id, nil, nil)
		}
		payload := map[string]any{"Type": bunnyTypes[kind], "Name": relative, "Value": value, "Ttl": ttl}
		if rule != nil {
			payload["SmartRoutingType"] = 2
			payload["GeolocationLatitude"] = rule.Latitude
			payload["GeolocationLongitude"] = rule.Longitude
		}
		if id == "" {
			return b.api(ctx, http.MethodPut, base, payload, nil)
		}
		return b.api(ctx, http.MethodPost, base+"/"+id, payload, nil)
	}
	return set, nil
}

func (b *bunnyDNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	set, err := readDNSRecords(ctx, name, b.records)
	if err != nil {
		return nil, err
	}
	return set.lookup(name), nil
}

func (b *bunnyDNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	if _, ok := bunnyTypes[kind]; !ok {
		return ErrInvalid
	}
	set, err := readDNSRecords(ctx, name, b.records)
	if err != nil {
		return err
	}
	return set.replace(ctx, kind, values, ttl)
}

func (b *bunnyDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	set, err := readDNSRecords(ctx, name, b.records)
	if err != nil {
		return err
	}
	return set.challenge(ctx, value, ttl, add)
}
