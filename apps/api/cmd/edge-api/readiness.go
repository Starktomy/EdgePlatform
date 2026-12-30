package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
	// The probe dials this replica directly, without needing public DNS.
	if site.Origin == "" && !site.tlsEnabled() {
		site.Origin = "https://localhost"
	}
	if _, err := originHost(site.Origin); err != nil {
		return err
	}
	origin, err := url.Parse(site.Origin)
	if err != nil {
		return errors.New("invalid origin")
	}
	host, serverName := origin.Host, origin.Hostname()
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
	scheme := "https"
	if !site.tlsEnabled() {
		scheme = "http"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host+"/readyz", nil)
	if err != nil {
		return err
	}
	req.Host = host
	if !site.tlsEnabled() {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address.String())
		},
	}
	if site.tlsEnabled() {
		transport.TLSClientConfig = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	}
	defer transport.CloseIdleConnections()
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
