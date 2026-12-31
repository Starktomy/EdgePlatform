package cdn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/routing"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

type ingressReceipt struct {
	machine     string
	hosts       []string
	fingerprint [32]byte
	regions     []string
	port        uint32
}

func familyOf(a netip.Addr) string {
	if a.Is4() {
		return "A"
	}
	return "AAAA"
}

func readySteeringEndpoints(ctx context.Context, db steeringQueryer, site string) (steeringEndpoints, error) {
	out := steeringEndpoints{byHost: map[string][]string{}, byRegion: map[string]map[string][]string{}, managed: map[string]map[string][][32]byte{}, hold: map[string]bool{}, regions: []string{}}
	// Read the placement, health and route evidence in a single snapshot;
	// provider calls and network checks always happen after it is released.
	tx, ok := db.(*sql.Tx)
	if !ok {
		pool, ok := db.(*sql.DB)
		if !ok {
			return out, ErrInvalid
		}
		var err error
		tx, err = pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			return out, err
		}
		defer tx.Rollback()
	}
	lookup, err := routing.NewVIPLookup(ctx, tx)
	if err != nil {
		return out, err
	}
	var approval clusterApproval
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT approval FROM cdn_distributions WHERE site_id=UNHEX(?)`, site).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if len(raw) > 0 && json.Unmarshal(raw, &approval) != nil {
		return out, ErrConflict
	}
	// Track all approved owners, even when an offline replica has disappeared
	// from the healthy set. A shared VIP requires managed routing evidence.
	owners := map[netip.Addr]int{}
	for _, t := range approval.Targets {
		if t.Action == "remove" || len(t.Sources) == 0 {
			continue
		}
		for _, v := range t.Listeners {
			ip := parseListener(v).Addr()
			owners[ip]++
			if t.Action != "skip" && publicDNSAddress(ip) {
				out.hold[familyOf(ip)] = true
			}
		}
	}
	sources := map[string][]string{}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.machine_id)),pc.region FROM cdn_placements p
 JOIN cdn_placement_clusters pc ON pc.placement_id=p.id WHERE p.site_id=UNHEX(?) ORDER BY p.machine_id,pc.region`, site)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var id, region string
		if err = rows.Scan(&id, &region); err != nil {
			rows.Close()
			return out, err
		}
		sources[id] = append(sources[id], region)
	}
	if err = rows.Close(); err != nil {
		return out, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),m.fault_domain,r.cdn_manifest,a.active_digest
 FROM cdn_placements p JOIN machines m ON m.id=p.machine_id
 JOIN assignments a ON a.machine_id=p.machine_id AND a.module=3 AND a.retired_at IS NULL AND a.state='active' AND a.active_rev>0
 JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.active_rev AND COALESCE(r.error_code,'')='' AND r.verified=1 AND r.expires_at>UTC_TIMESTAMP(6)
 JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 JOIN cdn_sites site ON site.id=rs.site_id AND site.project_id=rs.project_id AND site.entitlement_id=rs.entitlement_id
 JOIN entitlements e ON e.id=rs.entitlement_id AND e.project_id=rs.project_id AND e.state='active'
 JOIN contracts ct ON ct.id=e.contract_id AND ct.state='active' AND (ct.valid_until IS NULL OR ct.valid_until>UTC_TIMESTAMP(6))
 JOIN machine_worker_health w ON w.machine_id=m.id AND w.module=3 AND w.active_digest=a.active_digest
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest AND mc.auth_epoch=m.auth_epoch
 WHERE p.site_id=UNHEX(?) AND p.drain_since IS NULL AND m.lifecycle='online' AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)
 AND w.reachable=1 AND w.ready=1 AND w.active_assignment_id=a.id AND w.active_resource_id=a.resource_id
 AND w.active_revision=r.revision AND w.updated_at>UTC_TIMESTAMP(6)-INTERVAL 2 MINUTE
 AND w.last_probe_unix_ms>UNIX_TIMESTAMP(NOW(3)-INTERVAL 2 MINUTE)*1000
 AND w.last_probe_unix_ms<=UNIX_TIMESTAMP(NOW(3)+INTERVAL 2 MINUTE)*1000
 AND (rs.serve_until IS NULL OR rs.serve_until>UTC_TIMESTAMP(6))
 AND JSON_CONTAINS(m.capabilities,'"cdn_https_v1"') AND r.cdn_manifest IS NOT NULL ORDER BY m.fault_domain,p.machine_id`, site)
	if err != nil {
		return out, err
	}
	receipts := map[netip.Addr][]ingressReceipt{}
	for rows.Next() {
		var machine, region string
		var data, digest []byte
		if err = rows.Scan(&machine, &region, &data, &digest); err != nil {
			rows.Close()
			return out, err
		}
		var manifest artifact.Manifest
		if proto.Unmarshal(data, &manifest) != nil || !policy.ValidCDNOrigins(manifest.GetCdn()) ||
			hex.EncodeToString(manifest.MachineId) != machine || !bytes.Equal(manifest.GetDesired().GetContentSha256(), digest) {
			continue
		}
		values, err := proto.MarshalOptions{Deterministic: true}.Marshal(manifest.GetCdn())
		sum := sha256.Sum256(values)
		if err != nil || !bytes.Equal(sum[:], digest) {
			continue
		}
		regions := sources[machine]
		if len(regions) == 0 {
			regions = []string{strings.TrimSpace(region)}
		}
		for _, v := range manifest.GetCdn().Sites {
			if hex.EncodeToString(v.Id) != site || len(v.CertificateSha256) != 32 {
				continue
			}
			for _, listener := range manifest.GetCdn().Listeners {
				a, ok := addressFromBytes(listener.Address)
				if !ok || !publicDNSAddress(a) {
					continue
				}
				receipts[a] = append(receipts[a], ingressReceipt{machine, v.VerifiedHosts, [32]byte(v.CertificateSha256), regions, listener.Port})
			}
		}
	}
	if err = rows.Close(); err != nil {
		return out, err
	}
	for a, received := range receipts {
		expected, err := lookup(a)
		if errors.Is(err, routing.ErrConflict) || err == nil && len(expected) == 0 && max(owners[a], len(received)) > 1 {
			out.hold[familyOf(a)] = true
			continue
		}
		if err != nil {
			return out, err
		}
		out.addIngress(a, expected, received)
	}
	for host, ips := range out.byHost {
		slices.Sort(ips)
		out.byHost[host] = slices.Compact(ips)
		for region, ips := range out.byRegion[host] {
			slices.Sort(ips)
			out.byRegion[host][region] = slices.Compact(ips)
			if region != "" {
				out.regions = append(out.regions, region)
			}
		}
	}
	slices.Sort(out.regions)
	out.regions = slices.Compact(out.regions)
	return out, nil
}

func (out *steeringEndpoints) addIngress(ip netip.Addr, expected []string, received []ingressReceipt) {
	if len(received) == 0 {
		return
	}
	managed := len(expected) > 0
	if managed {
		out.hold[familyOf(ip)] = true
	}
	if !managed {
		expected = []string{received[0].machine}
	}
	byMachine := map[string]ingressReceipt{}
	for _, r := range received {
		byMachine[r.machine] = r
	}
	for _, host := range byMachine[expected[0]].hosts {
		var regions []string
		var certs [][32]byte
		for _, id := range expected {
			r, ok := byMachine[id]
			if !ok || managed && r.port != 443 || !slices.Contains(r.hosts, host) {
				break
			}
			regions = append(regions, r.regions...)
			certs = append(certs, r.fingerprint)
		}
		if len(certs) != len(expected) {
			continue
		}
		if managed {
			if out.managed[host] == nil {
				out.managed[host] = map[string][][32]byte{}
			}
			out.managed[host][ip.String()] = certs
		}
		out.byHost[host] = append(out.byHost[host], ip.String())
		if out.byRegion[host] == nil {
			out.byRegion[host] = map[string][]string{}
		}
		for _, region := range regions {
			out.byRegion[host][region] = append(out.byRegion[host][region], ip.String())
		}
	}
}

func heldFamilies(host string, out steeringEndpoints) map[string]bool {
	held := map[string]bool{}
	for k := range out.hold {
		held[k] = true
	}
	for _, ip := range out.byHost[host] {
		if a, err := netip.ParseAddr(ip); err == nil {
			delete(held, familyOf(a))
		}
	}
	return held
}

func withoutHeld(records []SteeringRecord, held map[string]bool) []SteeringRecord {
	return slices.DeleteFunc(records, func(r SteeringRecord) bool { return held[r.Type] })
}

// Validate SNI, hostname, trust chain and the approved leaf before exposing a
// routed VIP. Only a literal, authorized public address on port 443 is dialed.
// There is no user-supplied URL, origin request, redirect, or DNS lookup.
func verifyPublishedIngress(ctx context.Context, host string, out steeringEndpoints) error {
	if len(out.managed[host]) == 0 {
		return nil
	}
	if !netpolicy.DNSName(host) {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for value, leaves := range out.managed[host] {
		ip, err := netip.ParseAddr(value)
		if err != nil || !netpolicy.PublicIP(ip) {
			return ErrConflict
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
		conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, 443).String())
		if err != nil {
			return err
		}
		chain := conn.(*tls.Conn).ConnectionState().PeerCertificates
		conn.Close()
		if len(chain) == 0 || !slices.Contains(leaves, sha256.Sum256(chain[0].Raw)) {
			return ErrConflict
		}
	}
	return nil
}
