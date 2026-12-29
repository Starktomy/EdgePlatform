package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestPublicAddressesAndSourceFamilies(t *testing.T) {
	public4 := netip.MustParseAddr("9.9.9.9")
	public6 := netip.MustParseAddr("2606:4700:4700::1111")
	source4 := netip.MustParseAddr("10.0.0.2")
	source6 := netip.MustParseAddr("fd00::1")
	lookup := func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "test.example." {
			t.Fatalf("unexpected lookup %q %q", network, name)
		}
		return []netip.Addr{netip.AddrFrom16(public4.As16()), public6}, nil
	}
	for _, test := range []struct {
		s     Sources
		count int
		first netip.Addr
	}{
		{Sources{}, 2, public4},
		{Sources{IPv4: source4}, 1, public4},
		{Sources{IPv6: source6}, 1, public6},
		{Sources{IPv4: source4, IPv6: source6}, 2, public4},
	} {
		got, err := test.s.resolve(t.Context(), "Test.Example:443", lookup, nil)
		if err != nil || len(got) != test.count || got[0].Addr() != test.first || got[0].Port() != 443 {
			t.Fatalf("sources %v: %v, %v", test.s, got, err)
		}
	}
	if _, err := (Sources{}).resolve(t.Context(), "test.example:443", lookup, map[netip.Addr]bool{public6: true}); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted local interface in DNS answers")
	}
}

func TestForbiddenDestinations(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0:80", "127.0.0.1:80", "[::1]:80", "10.1.1.1:80", "192.168.1.1:80", "172.18.0.1:80",
		"169.254.169.254:80", "100.100.100.200:80", "168.63.129.16:80", "[fd00:ec2::254]:80",
		"[::ffff:127.0.0.1]:80", "[::ffff:9.9.9.9]:53", "[2002:7f00:1::]:80", "[64:ff9b::7f00:1]:80",
		"[fe80::1%eth0]:80", "[2001:db8::1]:80", "[3fff::1]:80", "225.1.1.1:123", "192.0.2.1:80",
		"198.18.0.1:1", "203.0.113.10:80", "240.0.0.1:53", "example.org:0", "example.org:65536", "127.1:80",
		"localhost:80", "host.local:443", "metadata.google.internal:80", "localdomain:8080", "a..example:80", "foo@example.org:80",
	} {
		got, err := (Sources{}).resolve(t.Context(), address, nil, nil)
		if !errors.Is(err, ErrDenied) {
			t.Errorf("accepted %q: %v %v", address, got, err)
		}
	}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.1")}, nil
	}
	if _, err := (Sources{}).resolve(t.Context(), "mixed.example:443", lookup, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted mixed DNS answers")
	}
}
