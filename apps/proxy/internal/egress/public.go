// Package egress validates public proxy destinations before opening a socket.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

var ErrDenied = errors.New("destination excluded by egress policy")

// Sources is a host-owned pair of source IPs. If a policy binds one family,
// the other family cannot silently fall back to an unbound system address.
type Sources struct {
	IPv4, IPv6 netip.Addr
}

func (s Sources) ForTarget(ip netip.Addr) (netip.Addr, bool) {
	if s == (Sources{}) {
		return netip.Addr{}, true
	}
	source := s.IPv4
	if ip.Is6() {
		source = s.IPv6
	}
	return source, source.IsValid() && source.Is4() == ip.Is4()
}

// Conservatively exclude special-purpose space, including translation and
// transition ranges, even when a more specific allocation is routable.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
// https://www.iana.org/assignments/iana-ipv6-special-registry/
var excluded = func() []netip.Prefix {
	var result []netip.Prefix
	for _, network := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24",
		"192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24",
		"192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "168.63.129.16/32", "2001::/23", "2001:db8::/32",
		"2002::/16", "2620:4f:8000::/48", "3fff::/20",
	} {
		result = append(result, netip.MustParsePrefix(network))
	}
	return result
}()

func publicIP(ip netip.Addr) bool {
	if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, prefix := range excluded {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func localAddresses() (map[netip.Addr]bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	result := make(map[netip.Addr]bool, len(addrs))
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return nil, ErrDenied
		}
		result[prefix.Addr().Unmap()] = true
	}
	return result, nil
}

func dnsName(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa", ".onion", ".invalid"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return strings.Trim(last, "0123456789") != ""
}

type lookupIP func(context.Context, string, string) ([]netip.Addr, error)

// Reject mixed public and private DNS answers. Pass only the resulting
// numeric addresses to the kernel, without a second name lookup.
func (s Sources) resolve(ctx context.Context, address string, lookup lookupIP, local map[netip.Addr]bool) ([]netip.AddrPort, error) {
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return nil, ErrDenied
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return nil, ErrDenied
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		name := strings.TrimSuffix(strings.ToLower(host), ".")
		if !dnsName(name) || strings.HasPrefix(address, "[") {
			return nil, ErrDenied
		}
		answers, err := lookup(ctx, "ip", name+".")
		if err != nil {
			return nil, err
		}
		// Go resolvers can represent A records as IPv4-mapped IPv6.
		for _, ip := range answers {
			ips = append(ips, ip.Unmap())
		}
	}
	var result []netip.AddrPort
	for _, ip := range ips {
		if !publicIP(ip) || local[ip] || ip == s.IPv4 || ip == s.IPv6 {
			return nil, ErrDenied
		}
		if _, ok := s.ForTarget(ip); ok {
			result = append(result, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	if len(result) == 0 {
		return nil, ErrDenied
	}
	return result, nil
}

func (s Sources) Resolve(ctx context.Context, address string) ([]netip.AddrPort, error) {
	local, err := localAddresses()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.resolve(ctx, address, net.DefaultResolver.LookupNetIP, local)
}

func (s Sources) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	destinations, err := s.Resolve(ctx, address)
	if err != nil {
		return nil, err
	}
	for _, dest := range destinations {
		dialer := net.Dialer{Timeout: 4 * time.Second}
		if source, _ := s.ForTarget(dest.Addr()); source.IsValid() {
			local := netip.AddrPortFrom(source, 0)
			if network == "tcp" {
				dialer.LocalAddr = net.TCPAddrFromAddrPort(local)
			} else {
				dialer.LocalAddr = net.UDPAddrFromAddrPort(local)
			}
		}
		var conn net.Conn
		conn, err = dialer.DialContext(ctx, network, dest.String())
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, err
}
