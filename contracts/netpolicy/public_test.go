package netpolicy

import (
	"net/netip"
	"testing"
)

func TestPublicIP(t *testing.T) {
	for _, addr := range []string{
		"0.1.2.3", "10.0.0.1", "100.127.255.255", "127.1.2.3", "168.63.129.16",
		"169.254.169.254", "172.31.255.255", "192.168.1.1", "192.0.2.1", "198.19.1.2",
		"203.0.113.1", "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:9.9.9.9",
		"::ffff:127.0.0.1", "64:ff9b::1", "2001::1", "2001:db8::1", "3fff::1", "2002::1",
		"fd00::1", "fe80::1", "ff02::1", "2606:4700::1%eth0",
	} {
		if PublicIP(netip.MustParseAddr(addr)) {
			t.Errorf("accepted excluded address %q", addr)
		}
	}
	if PublicIP(netip.Addr{}) {
		t.Error("accepted invalid address")
	}
	for _, addr := range []string{"93.184.216.2", "100.128.0.1", "172.32.0.1", "2606:2800:220:1::2"} {
		if !PublicIP(netip.MustParseAddr(addr)) {
			t.Errorf("rejected public address %q", addr)
		}
	}
}
