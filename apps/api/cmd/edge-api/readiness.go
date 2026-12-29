package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Probe this replica directly, even when the public origins resolve to a load
// balancer. Keep the public host for TLS verification, SNI and HTTP routing.
func (c serviceConfig) checkLocalReadiness(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for _, site := range []siteConfig{c.Portal, c.Console} {
		if err := site.checkReady(ctx); err != nil {
			return fmt.Errorf("check listener %s: %w", site.Listen, err)
		}
	}
	return nil
}

func (site siteConfig) checkReady(ctx context.Context) error {
	if _, err := originHost(site.Origin); err != nil {
		return err
	}
	address, err := netip.ParseAddrPort(site.Listen)
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || address.Addr().IsMulticast() {
		return errors.New("invalid listener")
	}
	if address.Addr().IsUnspecified() {
		loopback := netip.IPv6Loopback()
		if address.Addr().Is4() {
			loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		address = netip.AddrPortFrom(loopback, address.Port())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.Origin+"/readyz", nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address.String())
		},
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readiness returned HTTP %d", resp.StatusCode)
	}
	return nil
}
