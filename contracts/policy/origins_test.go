package policy

import (
	"net/netip"
	"testing"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

func TestCDNOriginsValidateWireAddresses(t *testing.T) {
	origin := func(ip string) *artifact.CDNOrigin {
		return &artifact.CDNOrigin{Address: netip.MustParseAddr(ip).AsSlice(), Port: 443, Host: "origin.example"}
	}
	primary := origin("93.184.216.2")
	site := &artifact.Site{Backend: &artifact.Site_HttpOrigin{HttpOrigin: primary}}
	plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{Address: []byte{93, 184, 216, 1}}}, Sites: []*artifact.Site{site}}
	if !ValidCDNOrigins(plan) {
		t.Fatal("legacy public backend rejected")
	}
	site.Origins = []*artifact.CDNOrigin{primary, origin("2606:2800:220:1::2")}
	if !ValidCDNOrigins(plan) {
		t.Fatal("dual-stack origins rejected")
	}
	for _, bad := range []*artifact.CDNOrigin{nil, {}, origin("127.0.0.1"), origin("10.0.0.1"),
		origin("::ffff:127.0.0.1"), origin("fd00::1"), origin("169.254.169.254"), origin("93.184.216.1")} {
		site.Origins[1] = bad
		if ValidCDNOrigins(plan) {
			t.Fatalf("unsafe failover accepted: %v", bad)
		}
	}
	site.Origins = []*artifact.CDNOrigin{primary}
	site.Backend = &artifact.Site_HttpOrigin{HttpOrigin: origin("::1")}
	if ValidCDNOrigins(plan) {
		t.Fatal("unsafe legacy backend accepted alongside public list")
	}
	site.Backend = nil
	primary.Http3 = true
	if ValidCDNOrigins(plan) {
		t.Fatal("HTTP/3 missing a TLS name accepted")
	}
	primary.TlsName = "origin.example"
	if !ValidCDNOrigins(plan) {
		t.Fatal("authenticated HTTP/3 origin rejected")
	}
	primary.TlsName = "metadata.google.internal"
	if ValidCDNOrigins(plan) {
		t.Fatal("internal SNI accepted")
	}
	plan.Sites = nil
	if !ValidCDNOrigins(plan) {
		t.Fatal("withdrawal blocked")
	}
	plan.CacheLimits = &artifact.CDNCacheLimits{MemoryMib: 4097}
	if ValidCDNOrigins(plan) {
		t.Fatal("oversized memory cache limit accepted")
	}
	plan.CacheLimits = &artifact.CDNCacheLimits{MemoryMib: 256, DiskMib: 16385}
	if ValidCDNOrigins(plan) {
		t.Fatal("oversized disk cache limit accepted")
	}
	plan.CacheLimits = &artifact.CDNCacheLimits{MemoryMib: 256, DiskMib: 1024}
	if !ValidCDNOrigins(plan) {
		t.Fatal("valid cache limits rejected")
	}
}

func TestCDNOriginsExcludeEveryListener(t *testing.T) {
	l := func(ip string) *artifact.Listener {
		return &artifact.Listener{Address: netip.MustParseAddr(ip).AsSlice(), Port: 443, Transport: artifact.Listener_TCP}
	}
	origin := &artifact.CDNOrigin{Address: netip.MustParseAddr("93.184.216.1").AsSlice(), Port: 443, Host: "origin.example"}
	plan := &artifact.CDNPlan{Sites: []*artifact.Site{{Origins: []*artifact.CDNOrigin{origin}}}, Listeners: []*artifact.Listener{l("93.184.216.2"), l("93.184.216.3")}}
	if !ValidCDNOrigins(plan) {
		t.Fatal("valid multi-listener plan rejected")
	}
	plan.Listeners[1] = l("93.184.216.1")
	if ValidCDNOrigins(plan) {
		t.Fatal("secondary listener used as origin")
	}
	plan.Listeners[1] = l("93.184.216.2")
	if ValidCDNOrigins(plan) {
		t.Fatal("duplicate listener accepted")
	}
}
