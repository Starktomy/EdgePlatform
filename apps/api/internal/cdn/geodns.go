package cdn

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxGeoRules = 16

// GeoRule maps one provider selector to an existing site placement region.
// Coordinates are optional pointers since zero is a valid coordinate.
type GeoRule struct {
	Region    string   `json:"region"`
	Line      string   `json:"line,omitempty"`
	Latitude  *float64 `json:"latitude,omitempty"`
	Longitude *float64 `json:"longitude,omitempty"`
}

type dnsScope struct {
	line     string
	geo      bool
	lat, lon int64 // millionths of a degree
}

func geoScope(lat, lon float64) dnsScope {
	return dnsScope{geo: true, lat: int64(math.Round(lat * 1e6)), lon: int64(math.Round(lon * 1e6))}
}

func (r *GeoRule) scope() dnsScope {
	if r == nil {
		return dnsScope{}
	}
	if r.Latitude != nil && r.Longitude != nil {
		return geoScope(*r.Latitude, *r.Longitude)
	}
	return dnsScope{line: strings.ToLower(r.Line)}
}

func validateGeoRules(provider string, rules []GeoRule) error {
	if len(rules) > maxGeoRules {
		return ErrInvalid
	}
	seen := make(map[dnsScope]bool)
	for _, r := range rules {
		if r.Region == "" || strings.TrimSpace(r.Region) != r.Region || utf8.RuneCountInString(r.Region) > 96 || strings.IndexFunc(r.Region, unicode.IsControl) >= 0 {
			return ErrInvalid
		}
		switch provider {
		case "dnspod":
			if r.Line == "" || r.Line == "默认" || r.Line == "0" || strings.EqualFold(r.Line, "default") || strings.TrimSpace(r.Line) != r.Line || utf8.RuneCountInString(r.Line) > 96 || strings.IndexFunc(r.Line, unicode.IsControl) >= 0 || r.Latitude != nil || r.Longitude != nil {
				return ErrInvalid
			}
		case "bunny":
			if r.Line != "" || r.Latitude == nil || r.Longitude == nil || math.IsNaN(*r.Latitude) || math.IsNaN(*r.Longitude) || math.Abs(*r.Latitude) > 90 || math.Abs(*r.Longitude) > 180 {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
		key := r.scope()
		if seen[key] {
			return ErrInvalid
		}
		seen[key] = true
	}
	return nil
}

func checkGeoRegions(ctx context.Context, tx *sql.Tx, site string, rules []GeoRule) error {
	if len(rules) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT COALESCE(pc.region,m.fault_domain) FROM cdn_placements p
 JOIN machines m ON m.id=p.machine_id LEFT JOIN cdn_placement_clusters pc ON pc.placement_id=p.id
 WHERE p.site_id=UNHEX(?) AND p.drain_since IS NULL`, site)
	if err != nil {
		return err
	}
	defer rows.Close()
	placed := map[string]bool{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return err
		}
		placed[strings.TrimSpace(name)] = true
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, r := range rules {
		if !placed[r.Region] {
			return ruleError("geo_region_unavailable", "调度区域必须已部署本站点", ErrConflict)
		}
	}
	return nil
}

func decodeGeoRules(raw []byte) ([]GeoRule, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var rules []GeoRule
	if json.Unmarshal(raw, &rules) != nil {
		return nil, ErrInvalid
	}
	return rules, nil
}

func mergeGeoRules(current, previous []GeoRule) []GeoRule {
	var out []GeoRule
	seen := map[dnsScope]bool{}
	for _, set := range [][]GeoRule{current, previous} {
		for _, r := range set {
			if !seen[r.scope()] {
				seen[r.scope()] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// DNSPod needs a default line alongside explicit split zones. Bunny uses
// geographical records for a family whenever a mapped site is healthy.
// Otherwise retain the ordinary healthy set for that family.
func geographicRecords(host string, rules []GeoRule, endpoints steeringEndpoints) []SteeringRecord {
	out := steeringRecords(endpoints.byHost[host])
	for _, rule := range rules {
		records := steeringRecords(endpoints.byRegion[host][rule.Region])
		for i, r := range records {
			if rule.Latitude != nil && len(r.Values) > 0 {
				out[i].Values = []string{}
			}
			r.Rule = &rule
			out = append(out, r)
		}
	}
	return out
}

func visibleRecords(host string, rules []GeoRule, endpoints steeringEndpoints) []SteeringRecord {
	visible := []SteeringRecord{}
	for _, r := range geographicRecords(host, rules, endpoints) {
		if len(r.Values) != 0 {
			visible = append(visible, r)
		}
	}
	return visible
}

type externalDNS interface {
	records(context.Context, string) (externalRecords, error)
}

// Plan writes for the default set and the explicitly managed scopes only.
func applySteering(ctx context.Context, provider dnsProvider, p steeringPolicy, records []SteeringRecord) error {
	external, ok := provider.(externalDNS)
	if !ok {
		if len(p.rules) > 0 || len(p.managed) > 0 {
			return ErrInvalid
		}
		for _, r := range records {
			if err := provider.Replace(ctx, p.domain, r.Type, r.Values, p.ttl); err != nil {
				return err
			}
		}
		return nil
	}
	set, err := readDNSRecords(ctx, p.domain, external.records)
	if err != nil {
		return err
	}
	families := map[string]bool{}
	for _, record := range records {
		families[record.Type] = true
	}
	known := map[dnsScope]bool{{}: true}
	for _, rule := range p.rules {
		known[rule.scope()] = true
	}
	for _, rule := range p.managed {
		if known[rule.scope()] {
			continue
		}
		known[rule.scope()] = true
		for _, kind := range []string{"A", "AAAA"} {
			if !families[kind] {
				continue
			}
			records = append(records, SteeringRecord{Rule: &rule, Type: kind})
		}
	}
	// Validate both address families before making the first provider call.
	for _, rr := range set.records {
		if rr.protected && known[rr.scope] && (rr.kind == "A" || rr.kind == "AAAA") {
			return ErrConflict
		}
	}
	// Move existing Bunny addresses between fallback and geographic
	// records in place. Creating a second identical address can be rejected.
	if p.provider == "bunny" {
		moveBunnyAddresses(set.records, records, known)
	}
	// Publish replacements before clearing old scopes.
	for _, withdraw := range []bool{false, true} {
		for _, r := range records {
			if (len(r.Values) == 0) != withdraw {
				continue
			}
			scoped := externalRecords{write: set.write, rule: r.Rule}
			for _, rr := range set.records {
				if rr.scope == r.Rule.scope() {
					scoped.records = append(scoped.records, rr)
				}
			}
			if err = scoped.replace(ctx, r.Type, r.Values, p.ttl); err != nil {
				return err
			}
		}
	}
	return nil
}

func moveBunnyAddresses(existing []externalRecord, desired []SteeringRecord, managed map[dnsScope]bool) {
	type key struct {
		scope       dnsScope
		kind, value string
	}
	wanted := map[key]bool{}
	for _, set := range desired {
		for _, v := range set.Values {
			wanted[key{set.Rule.scope(), set.Type, recordKey(set.Type, v)}] = true
		}
	}
	for _, rr := range existing {
		delete(wanted, key{rr.scope, rr.kind, recordKey(rr.kind, rr.value)})
	}
	for i := range existing {
		rr := &existing[i]
		if !managed[rr.scope] || rr.protected {
			continue
		}
		value := recordKey(rr.kind, rr.value)
		var target *dnsScope
		keep := false
		for _, set := range desired {
			if set.Type != rr.kind {
				continue
			}
			scope := set.Rule.scope()
			if scope == rr.scope && slices.Contains(set.Values, value) {
				keep = true
				break
			}
			if wanted[key{scope, rr.kind, value}] {
				target = &scope
			}
		}
		if !keep && target != nil {
			rr.scope = *target
			rr.ttl = 0 // force an update even when the requested TTL was unchanged
			delete(wanted, key{rr.scope, rr.kind, value})
		}
	}
}
