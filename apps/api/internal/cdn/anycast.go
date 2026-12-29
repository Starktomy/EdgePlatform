package cdn

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AnycastRequest is an operator simulation. Candidate reachability is not
// deployment evidence and must never be passed to applySteering.
type AnycastRequest struct {
	Provider string        `json:"provider"`
	GeoRules []GeoRule     `json:"geo_rules"`
	Fallback []string      `json:"fallback_order"`
	VIPs     []RegionalVIP `json:"vips"`
}

type RegionalVIP struct {
	Region     string   `json:"region"`
	Prefix     string   `json:"prefix"`
	Address    string   `json:"address"`
	Announcers []string `json:"announcers"`
	Ready      []string `json:"ready"`
}

type AnycastPreview struct {
	Simulation   bool             `json:"simulation"`
	Records      []SteeringRecord `json:"records"`
	Unavailable  []string         `json:"unavailable"`
	HoldFamilies []string         `json:"hold_families"`
}

var ErrRegionalOverlap = errors.New("overlapping prefixes cannot model independent regional advertisements")

func PreviewAnycast(in AnycastRequest, known map[string]bool) (AnycastPreview, error) {
	if len(in.VIPs) < 1 || len(in.VIPs) > 64 || len(in.GeoRules) < 1 || len(in.Fallback) < 1 || len(in.Fallback) > 64 ||
		validateGeoRules(in.Provider, in.GeoRules) != nil {
		return AnycastPreview{}, ErrInvalid
	}
	out := AnycastPreview{Simulation: true, Records: []SteeringRecord{}, Unavailable: []string{}, HoldFamilies: []string{}}
	families := map[string]bool{}
	prefixes := map[netip.Prefix]string{}
	owners := map[netip.Prefix][]string{}
	used := map[netip.Addr]bool{}
	regions := map[string][]string{}
	for _, vip := range in.VIPs {
		a, err := netip.ParseAddr(vip.Address)
		if err != nil || !publicDNSAddress(a) || used[a] || vip.Region == "" || strings.TrimSpace(vip.Region) != vip.Region || utf8.RuneCountInString(vip.Region) > 96 || strings.IndexFunc(vip.Region, unicode.IsControl) >= 0 {
			return AnycastPreview{}, ErrInvalid
		}
		p, err := netip.ParsePrefix(vip.Prefix)
		if err != nil || p.Bits() == 0 || p != p.Masked() || !p.Contains(a) || len(vip.Announcers) == 0 || len(vip.Announcers) > 64 || len(vip.Ready) > len(vip.Announcers) {
			return AnycastPreview{}, ErrInvalid
		}
		for prefix, region := range prefixes {
			if region != vip.Region && p.Overlaps(prefix) {
				return AnycastPreview{}, ErrRegionalOverlap
			}
		}
		prefixes[p] = vip.Region
		used[a] = true
		family := "AAAA"
		if a.Is4() {
			family = "A"
		}
		families[family] = true
		pending := map[string]bool{}
		for _, id := range vip.Announcers {
			if !known[id] || pending[id] {
				return AnycastPreview{}, ErrInvalid
			}
			pending[id] = true
		}
		// Addresses inside one announcement must agree on its complete ingress set.
		ids := slices.Sorted(slices.Values(vip.Announcers))
		if prior, ok := owners[p]; ok && !slices.Equal(prior, ids) {
			return AnycastPreview{}, ErrInvalid
		}
		owners[p] = ids
		for _, id := range vip.Ready {
			if !pending[id] {
				return AnycastPreview{}, ErrInvalid
			}
			delete(pending, id)
		}
		if _, ok := regions[vip.Region]; !ok {
			regions[vip.Region] = []string{}
		}
		if len(pending) > 0 {
			out.Unavailable = append(out.Unavailable, a.String())
			continue
		}
		regions[vip.Region] = append(regions[vip.Region], a.String())
	}
	for _, ips := range regions {
		if len(ips) > maxDNSValues {
			return AnycastPreview{}, ErrInvalid
		}
		slices.Sort(ips)
	}
	// Bunny cannot represent one VIP at multiple independent coordinates.
	mapped := map[string]bool{}
	for _, rule := range in.GeoRules {
		if _, ok := regions[rule.Region]; !ok || in.Provider == "bunny" && mapped[rule.Region] {
			return AnycastPreview{}, ErrInvalid
		}
		mapped[rule.Region] = true
	}
	seen := map[string]bool{}
	for _, region := range in.Fallback {
		if _, ok := regions[region]; !ok || seen[region] {
			return AnycastPreview{}, ErrInvalid
		}
		seen[region] = true
	}
	// A missing fallback never becomes an empty DNS update. Hold that family
	// while the other family can still produce a candidate record set.
	for _, family := range []string{"A", "AAAA"} {
		if !families[family] {
			continue
		}
		var fallback []string
		for _, region := range in.Fallback {
			for _, r := range steeringRecords(regions[region]) {
				if r.Type == family && len(r.Values) > 0 {
					fallback = r.Values
					break
				}
			}
			if len(fallback) > 0 {
				break
			}
		}
		if len(fallback) == 0 {
			out.HoldFamilies = append(out.HoldFamilies, family)
			continue
		}
		const key = "preview"
		endpoints := steeringEndpoints{byHost: map[string][]string{key: fallback}, byRegion: map[string]map[string][]string{key: regions}}
		for _, r := range visibleRecords(key, in.GeoRules, endpoints) {
			if r.Type == family {
				out.Records = append(out.Records, r)
			}
		}
	}
	slices.Sort(out.Unavailable)
	return out, nil
}
