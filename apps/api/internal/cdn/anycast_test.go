package cdn

import (
	"errors"
	"slices"
	"testing"
)

func regionalExample() (AnycastRequest, map[string]bool) {
	return AnycastRequest{
		Provider: "dnspod", Fallback: []string{"eu", "am"}, GeoRules: []GeoRule{{Region: "eu", Line: "欧洲"}, {Region: "am", Line: "北美洲"}},
		VIPs: []RegionalVIP{
			{"eu", "2001:db8:1::/48", "2001:db8:1::1", []string{"a", "b"}, []string{"a"}},
			{"am", "2001:db8:2::/48", "2001:db8:2::2", []string{"c"}, []string{"c"}},
			{"eu", "192.0.2.0/24", "192.0.2.1", []string{"b"}, []string{"b"}},
		},
	}, map[string]bool{"a": true, "b": true, "c": true}
}
func TestAnycastAllAnnouncersAndPerFamilyFallback(t *testing.T) {
	in, known := regionalExample()
	out, err := PreviewAnycast(in, known)
	if err != nil || !out.Simulation || !slices.Equal(out.Unavailable, []string{"2001:db8:1::1"}) || len(out.Records) != 4 || len(out.HoldFamilies) > 0 {
		t.Fatalf("preview: %+v, %v", out, err)
	}
	for _, r := range out.Records {
		expected, region := "192.0.2.1", "eu"
		if r.Type == "AAAA" {
			expected, region = "2001:db8:2::2", "am"
		}
		if !slices.Equal(r.Values, []string{expected}) || r.Rule != nil && r.Rule.Region != region {
			t.Fatalf("wrong family or region: %+v", r)
		}
	}
	in.VIPs[1].Ready = nil
	out, err = PreviewAnycast(in, known)
	if err != nil || !slices.Equal(out.HoldFamilies, []string{"AAAA"}) || len(out.Records) != 2 {
		t.Fatalf("no IPv6 fallback: %+v", out)
	}
	in.VIPs[0].Ready = []string{"b", "a"}
	out, err = PreviewAnycast(in, known)
	if err != nil || len(out.HoldFamilies) != 0 || len(out.Records) != 4 {
		t.Fatalf("recovered: %+v", out)
	}
}
func TestAnycastBunnyNoDuplicateFallback(t *testing.T) {
	in, known := regionalExample()
	lat1, lat2, lon := 50.0, 10.0, 0.0
	in.Provider = "bunny"
	in.GeoRules = []GeoRule{{Region: "eu", Latitude: &lat1, Longitude: &lon}, {Region: "am", Latitude: &lat2, Longitude: &lon}}
	out, err := PreviewAnycast(in, known)
	if err != nil || len(out.Records) != 2 || out.Records[0].Rule == nil || out.Records[1].Rule == nil {
		t.Fatalf("geographic records: %+v, %v", out, err)
	}
	in.GeoRules[1].Region = "eu"
	if _, err = PreviewAnycast(in, known); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
func TestAnycastRejectsAmbiguousOwnership(t *testing.T) {
	for i, mutate := range []func(*AnycastRequest){
		func(p *AnycastRequest) { p.VIPs[1].Prefix = "2001:db8::/32" },
		func(p *AnycastRequest) { p.VIPs[0].Address = "2001:db8:3::1" },
		func(p *AnycastRequest) { p.VIPs[0].Announcers = nil },
		func(p *AnycastRequest) { p.VIPs[0].Announcers = []string{"a", "a"} },
		func(p *AnycastRequest) { p.VIPs[0].Ready = []string{"c"} },
		func(p *AnycastRequest) { p.VIPs[0].Ready = []string{"a", "a"} },
		func(p *AnycastRequest) { p.VIPs[0].Announcers = []string{"unknown"} },
		func(p *AnycastRequest) {
			extra := p.VIPs[0]
			extra.Address = "2001:db8:1::2"
			extra.Announcers = []string{"a"}
			p.VIPs = append(p.VIPs, extra)
		},
		func(p *AnycastRequest) { p.Fallback = []string{"eu", "eu"} },
		func(p *AnycastRequest) { p.GeoRules[0].Region = "unknown" },
	} {
		in, known := regionalExample()
		mutate(&in)
		want := ErrInvalid
		if i == 0 {
			want = ErrRegionalOverlap
		}
		if _, err := PreviewAnycast(in, known); !errors.Is(err, want) {
			t.Fatalf("invalid scenario %d: %v", i, err)
		}
	}
}
