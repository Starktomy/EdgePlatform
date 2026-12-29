package proxycontrol

import (
	"errors"
	"slices"
	"testing"
)

func TestNormalizePolicyCanonicalizesLimitsAndSources(t *testing.T) {
	got, err := NormalizePolicy(PolicyUpdate{MaxConnections: 4, MaxDevices: 2, RateBps: "08000000",
		Sources: []string{"203.0.113.9/24", "2001:db8::1/32", "203.0.113.0/24", "2001:db8::/32"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.RateBps != "8000000" || !slices.Equal(got.Sources,
		[]string{"2001:db8::/32", "203.0.113.0/24"}) {
		t.Fatalf("normalized policy = %+v", got)
	}
	for _, input := range []PolicyUpdate{
		{RateBps: ""}, {RateBps: "-1"}, {RateBps: "18446744073709551616"},
		{RateBps: "0", Sources: []string{""}},
		{RateBps: "0", Sources: []string{"::ffff:192.0.2.0/120"}},
		{RateBps: "0", Sources: []string{"not-a-prefix"}},
	} {
		if _, err := NormalizePolicy(input); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid policy %+v: %v", input, err)
		}
	}
}
