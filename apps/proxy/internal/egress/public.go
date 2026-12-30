// Package egress validates public proxy destinations before opening a socket.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"edge.local/platform/contracts/netpolicy"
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

var (
	localAddrMu    sync.Mutex
	localAddrCache map[netip.Addr]bool
	localAddrAt    time.Time
)

func localAddresses() (map[netip.Addr]bool, error) {
	localAddrMu.Lock()
	if localAddrCache != nil && time.Since(localAddrAt) < 2*time.Second {
		cached := localAddrCache
		localAddrMu.Unlock()
		return cached, nil
	}
	localAddrMu.Unlock()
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
	localAddrMu.Lock()
	localAddrCache = result
	localAddrAt = time.Now()
	localAddrMu.Unlock()
	return result, nil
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
		if !netpolicy.DNSName(name) || strings.HasPrefix(address, "[") {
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
		if !netpolicy.PublicIP(ip) || local[ip] || ip == s.IPv4 || ip == s.IPv6 {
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
