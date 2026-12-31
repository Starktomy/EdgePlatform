package routing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
)

const allLinks = `SELECT id,left_plan,right_plan,key_generation,mtu,0 AS service
 FROM backbone_links WHERE enabled=1 AND bgp_enabled=1
 UNION ALL SELECT id,left_plan,right_plan,key_generation,mtu,1 FROM routing_service_links`
const allEnds = `SELECT link_id,plan_id,public_key,endpoint_ip,port,tunnel_ip,allowed_prefixes FROM wireguard_ends
 UNION ALL SELECT link_id,plan_id,public_key,endpoint_ip,port,tunnel_ip,allowed_prefixes FROM routing_service_ends`

// Both host plans must opt in. The two private keys are generated and
// retained by the respective workers. This API has only their public keys.
func prepareServiceLink(ctx context.Context, tx *sql.Tx, left, right []byte, input LinkInput) ([]byte, []byte, error) {
	var same bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM routing_plan_specs l JOIN routing_plan_specs r
 JOIN machines a ON a.id=l.machine_id JOIN machines b ON b.id=r.machine_id AND b.org_id=a.org_id
 WHERE l.plan_id=UNHEX(?) AND r.plan_id=UNHEX(?) AND a.id=? AND b.id=?
 AND JSON_VALUE(l.summary,'$.host_network')=1 AND JSON_VALUE(r.summary,'$.host_network')=1)`,
		input.LeftPlan, input.RightPlan, left, right).Scan(&same)
	if err != nil {
		return nil, nil, err
	}
	if !same {
		return nil, nil, ErrConflict
	}
	endpoints := map[netip.Addr]bool{}
	for _, raw := range []string{input.LeftEndpointIP, input.RightEndpointIP} {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() && !netpolicy.ServiceIP(ip) || !ip.IsPrivate() && !netpolicy.PublicIP(ip) {
			return nil, nil, ErrInvalid
		}
		endpoints[ip] = true
	}
	for _, raw := range []string{input.LeftTunnel, input.RightTunnel} {
		ip := netip.MustParsePrefix(raw).Addr()
		if !netpolicy.ServiceIP(ip) || endpoints[ip] {
			return nil, nil, ErrInvalid
		}
	}
	// Access mode deliberately permits only the remote tunnel host.
	// Arbitrary corporate, management, transit and default routes remain
	// unavailable to a business attachment.
	if len(input.LeftAllowed) != 1 || input.LeftAllowed[0] != input.RightTunnel ||
		len(input.RightAllowed) != 1 || input.RightAllowed[0] != input.LeftTunnel ||
		input.LeftPort < 1024 || input.RightPort < 1024 {
		return nil, nil, ErrInvalid
	}
	l, err := hostWorkerKey(ctx, tx, left)
	if err != nil {
		return nil, nil, err
	}
	r, err := hostWorkerKey(ctx, tx, right)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(l, r) {
		return nil, nil, ErrConflict
	}
	return l, r, nil
}

func loadServiceTunnels(ctx context.Context, tx *sql.Tx, planID []byte, plan *artifact.RouterPlan) error {
	rows, err := tx.QueryContext(ctx, `SELECT l.link_id,ps.machine_id,l.public_key,r.public_key,
 r.endpoint_ip,r.port,l.tunnel_ip,r.tunnel_ip,l.port,b.mtu,l.allowed_prefixes
 FROM routing_service_ends l JOIN routing_service_links b ON b.id=l.link_id
 JOIN routing_service_ends r ON r.link_id=b.id AND r.plan_id<>l.plan_id
 JOIN routing_plan_specs ps ON ps.plan_id=r.plan_id
 WHERE l.plan_id=? ORDER BY b.id`, planID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		t := new(artifact.ServiceTunnel)
		var outer, local, remote, allowed []byte
		var port uint16
		if err = rows.Scan(&t.LinkId, &t.PeerMachineId, &t.LocalPublicKey, &t.PeerPublicKey,
			&outer, &port, &local, &remote, &t.ListenPort, &t.Mtu, &allowed); err != nil {
			return err
		}
		ep, ok := netip.AddrFromSlice(outer)
		src, a := netip.AddrFromSlice(local)
		dst, b := netip.AddrFromSlice(remote)
		var prefixes []string
		if !ok || !a || !b || json.Unmarshal(allowed, &prefixes) != nil || len(prefixes) != 1 ||
			prefixes[0] != netip.PrefixFrom(dst, dst.BitLen()).String() {
			return ErrInvalid
		}
		t.Endpoint = netip.AddrPortFrom(ep, port).String()
		t.LocalIp, t.PeerIp = src.String(), dst.String()
		t.ServiceIps = []string{dst.String()}
		plan.ServiceTunnels = append(plan.ServiceTunnels, t)
	}
	return rows.Err()
}
