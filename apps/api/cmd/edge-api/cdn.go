package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/machinestream"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/policy"
)

// This operator-only development input is deliberately separate from customer
// routes. No unverified tenant request can use it to claim a hostname.
type cdnInput struct {
	Machine string    `json:"machine"`
	Base    *uint64   `json:"base_revision"`
	Listen  string    `json:"listen"`
	Expires time.Time `json:"expires_at"`
	Sites   []struct {
		ID          string   `json:"id"`
		Project     string   `json:"project"`
		Entitlement string   `json:"entitlement"`
		Hosts       []string `json:"hosts"`
		Certificate string   `json:"certificate_sha256"`
		Origin      string   `json:"origin"`
		Host        string   `json:"host"`
		TLS         string   `json:"tls_name"`
		HTTP3       bool     `json:"http3"`
		Deny        []string `json:"denied_paths"`
		Namespace   string   `json:"cache_namespace"`
		TTL         uint32   `json:"public_cache_ttl_seconds"`
	} `json:"sites"`
}

func hexBytes(value string, size int) []byte {
	data, err := hex.DecodeString(value)
	if err != nil || len(data) != size {
		return nil
	}
	return data
}
func (in cdnInput) plan() (*artifact.CDNPlan, error) {
	addr, err := netip.ParseAddrPort(in.Listen)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().IsUnspecified() ||
		in.Base == nil || in.Sites == nil || len(in.Sites) > 128 || hexBytes(in.Machine, 16) == nil ||
		!in.Expires.After(time.Now().Add(15*time.Second)) || in.Expires.After(time.Now().Add(24*time.Hour)) {
		return nil, errors.New("invalid CDN target, base, sites or expiry")
	}
	plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{Address: addr.Addr().AsSlice(), Port: uint32(addr.Port()), Transport: artifact.Listener_TCP}}}
	hosts, ids := map[string]bool{}, map[string]bool{}
	for _, item := range in.Sites {
		origin, err := netip.ParseAddrPort(item.Origin)
		site := &artifact.Site{Id: hexBytes(item.ID, 16), ProjectId: hexBytes(item.Project, 16), EntitlementId: hexBytes(item.Entitlement, 16),
			Revision: *in.Base + 1, VerifiedHosts: item.Hosts, CacheNamespace: hexBytes(item.Namespace, 16), DeniedPaths: item.Deny,
			PublicCacheTtlSeconds: item.TTL, CertificateSha256: hexBytes(item.Certificate, 32)}
		if err != nil || origin.Port() == 0 || origin.Addr().Zone() != "" || origin == addr || site.Id == nil || ids[string(site.Id)] ||
			site.ProjectId == nil || site.EntitlementId == nil || site.CertificateSha256 == nil || site.CacheNamespace == nil ||
			item.Host == "" || len(item.Hosts) == 0 || len(item.Hosts) > 16 || item.TTL > 3600 || len(item.Deny) > 64 {
			return nil, errors.New("invalid CDN site or origin")
		}
		ids[string(site.Id)] = true
		for _, h := range item.Hosts {
			if hosts[h] || h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "*/: ") || len(hosts) >= 256 {
				return nil, errors.New("invalid or conflicting hostname")
			}
			hosts[h] = true
		}
		site.Backend = &artifact.Site_HttpOrigin{HttpOrigin: &artifact.CDNOrigin{Address: origin.Addr().AsSlice(), Port: uint32(origin.Port()), Host: item.Host, TlsName: item.TLS, Http3: item.HTTP3}}
		plan.Sites = append(plan.Sites, site)
	}
	if !policy.ValidCDNOrigins(plan) {
		return nil, errors.New("invalid CDN origin policy")
	}
	return plan, nil
}
func runCDNDev(ctx context.Context, db *sql.DB, command, value string) error {
	if command == "cdn-status-dev" {
		var desired, active uint64
		var state, reason string
		var verified sql.NullBool
		var expired bool
		err := db.QueryRowContext(ctx, `SELECT a.desired_rev,a.active_rev,a.state,r.verified,COALESCE(r.error_code,''),r.expires_at<=UTC_TIMESTAMP(6)
            FROM assignments a JOIN cdn_releases r ON a.id=r.assignment_id AND a.desired_rev=r.revision
            WHERE a.machine_id=? AND a.module=3 AND a.retired_at IS NULL`, hexBytes(value, 16)).Scan(&desired, &active, &state, &verified, &reason, &expired)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"revision": desired, "last_verified_revision": active, "assignment": state, "pending": !verified.Valid, "verified": verified.Bool, "error": reason, "expired": expired})
	}
	f, err := os.Open(value)
	if err != nil {
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() > 4<<20 {
		return errors.New("invalid CDN input file")
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var in cdnInput
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid CDN JSON")
	}
	plan, err := in.plan()
	if err != nil {
		return err
	}
	rev, err := machinestream.PublishDevelopmentCDN(ctx, db, hexBytes(in.Machine, 16), *in.Base, plan, in.Expires.UTC().Truncate(time.Second))
	if err != nil {
		return err
	}
	fmt.Println(rev)
	return nil
}
