package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

type PrefixAuthorizationInput struct {
	Prefix    string
	OriginASN uint32
	MaxLen    uint32
	Purpose   string
	ExpiresAt time.Time
}

type PrefixAuthorization struct {
	ID        string `json:"id"`
	Prefix    string `json:"prefix"`
	MaxLen    uint32 `json:"max_len"`
	OriginASN uint32 `json:"origin_asn"`
	Purpose   string `json:"purpose"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Service) AuthorizePrefix(ctx context.Context, actor string, input PrefixAuthorizationInput) (PrefixAuthorization, error) {
	if !validID(actor) || input.OriginASN == 0 || input.OriginASN == 23456 || input.MaxLen == 0 || input.MaxLen > 128 ||
		input.Purpose == "" || len(input.Purpose) > 96 ||
		input.ExpiresAt.Before(time.Now().Add(time.Minute)) || input.ExpiresAt.After(time.Now().Add(366*24*time.Hour)) {
		return PrefixAuthorization{}, ErrInvalid
	}
	prefix, err := netip.ParsePrefix(input.Prefix)
	if err != nil || !prefix.IsValid() || prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() ||
		prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" || prefix.Bits() == 0 || uint32(prefix.Bits()) > input.MaxLen ||
		prefix.Addr().Is4() && input.MaxLen > 32 || prefix.Addr().Is6() && input.MaxLen > 128 {
		return PrefixAuthorization{}, ErrInvalid
	}
	prefix = prefix.Masked()
	input.Prefix = prefix.String()
	tx, err := s.begin(ctx, false)
	if err != nil {
		return PrefixAuthorization{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return PrefixAuthorization{}, err
	}
	id, err := randomID()
	if err != nil {
		return PrefixAuthorization{}, err
	}
	evidenceDigest := sha256.Sum256([]byte(prefix.String() + "\x00" + input.Purpose))
	_, err = tx.ExecContext(ctx, `INSERT INTO prefix_authorizations(id,prefix,prefix_len,origin_asn,max_len,purpose,evidence_ref,expires_at)
 VALUES(?,?,?,?,?,?,?,?)`, id, prefix.Addr().AsSlice(), prefix.Bits(), input.OriginASN, input.MaxLen, input.Purpose,
		append([]byte("staff:"+actor+"\x00"), evidenceDigest[:]...), input.ExpiresAt.UTC())
	if err != nil {
		if isDuplicate(err) {
			return PrefixAuthorization{}, ErrConflict
		}
		return PrefixAuthorization{}, err
	}
	if err = tx.Commit(); err != nil {
		return PrefixAuthorization{}, err
	}
	return PrefixAuthorization{ID: hex.EncodeToString(id), Prefix: prefix.String(), MaxLen: input.MaxLen,
		OriginASN: input.OriginASN, Purpose: input.Purpose, ExpiresAt: input.ExpiresAt.UTC().Format(time.RFC3339Nano)}, nil
}

func (s *Service) ListPrefixAuthorizations(ctx context.Context, actor string) ([]PrefixAuthorization, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),prefix,prefix_len,max_len,origin_asn,purpose,
 DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ') FROM prefix_authorizations ORDER BY expires_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PrefixAuthorization{}
	for rows.Next() {
		var item PrefixAuthorization
		var raw []byte
		var length uint32
		if err := rows.Scan(&item.ID, &raw, &length, &item.MaxLen, &item.OriginASN, &item.Purpose, &item.ExpiresAt); err != nil {
			return nil, err
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok || length > 128 {
			return nil, ErrInvalid
		}
		item.Prefix = netip.PrefixFrom(addr.Unmap(), int(length)).String()
		out = append(out, item)
	}
	return out, rows.Err()
}

type LinkInput struct {
	Service                         bool
	LeftPlan, RightPlan             string
	LeftEndpointIP, RightEndpointIP string
	LeftPort, RightPort             uint32
	LeftTunnel, RightTunnel         string
	LeftAllowed, RightAllowed       []string
	MTU                             uint32
}

type LinkLeg struct {
	PlanID          string   `json:"plan_id"`
	MachineID       string   `json:"machine_id"`
	ChangeID        string   `json:"change_id"`
	ChangeState     string   `json:"change_state"`
	Digest          string   `json:"digest"`
	Revision        string   `json:"revision"`
	EndpointIP      string   `json:"endpoint_ip"`
	EndpointPort    uint32   `json:"endpoint_port"`
	TunnelAddress   string   `json:"tunnel_address"`
	AllowedPrefixes []string `json:"allowed_prefixes"`
	PublicKey       string   `json:"public_key"`
}

type Link struct {
	Service    bool    `json:"service,omitempty"`
	ID         string  `json:"id"`
	Generation string  `json:"generation"`
	MTU        uint32  `json:"mtu"`
	Left       LinkLeg `json:"left"`
	Right      LinkLeg `json:"right"`
}

func (s *Service) CreateLink(ctx context.Context, actor string, input LinkInput) (Link, error) {
	if !validID(actor) || !validID(input.LeftPlan) || !validID(input.RightPlan) || input.LeftPlan == input.RightPlan ||
		input.LeftPort == 0 || input.LeftPort > 65535 || input.RightPort == 0 || input.RightPort > 65535 ||
		input.MTU < 1280 || input.MTU > 9000 {
		return Link{}, ErrInvalid
	}
	leftEndpoint, err := parseLinkAddr(input.LeftEndpointIP)
	if err != nil {
		return Link{}, err
	}
	rightEndpoint, err := parseLinkAddr(input.RightEndpointIP)
	if err != nil {
		return Link{}, err
	}
	if leftEndpoint.Is4() != rightEndpoint.Is4() {
		return Link{}, ErrInvalid
	}
	leftTunnel, err := netip.ParsePrefix(input.LeftTunnel)
	if err != nil || !leftTunnel.IsValid() || leftTunnel.Addr().IsUnspecified() || leftTunnel.Addr().IsMulticast() ||
		leftTunnel.Addr().Is4() && leftTunnel.Bits() != 32 || leftTunnel.Addr().Is6() && leftTunnel.Bits() != 128 {
		return Link{}, ErrInvalid
	}
	rightTunnel, err := netip.ParsePrefix(input.RightTunnel)
	if err != nil || !rightTunnel.IsValid() || rightTunnel.Addr().IsUnspecified() || rightTunnel.Addr().IsMulticast() ||
		rightTunnel.Addr().Is4() && rightTunnel.Bits() != 32 || rightTunnel.Addr().Is6() && rightTunnel.Bits() != 128 ||
		leftTunnel.Addr().Is4() != rightTunnel.Addr().Is4() || leftTunnel.Addr() == rightTunnel.Addr() {
		return Link{}, ErrInvalid
	}
	if leftTunnel.Addr().Is4In6() || rightTunnel.Addr().Is4In6() || leftTunnel.Addr() == rightEndpoint || rightTunnel.Addr() == leftEndpoint {
		return Link{}, ErrInvalid
	}
	leftAllowed, err := normalizePrefixes(input.LeftAllowed, 0, true)
	if err != nil || len(leftAllowed) == 0 || len(leftAllowed) > 4096 {
		return Link{}, ErrInvalid
	}
	rightAllowed, err := normalizePrefixes(input.RightAllowed, 0, true)
	if err != nil || len(rightAllowed) == 0 || len(rightAllowed) > 4096 {
		return Link{}, ErrInvalid
	}
	input.LeftEndpointIP, input.RightEndpointIP = leftEndpoint.String(), rightEndpoint.String()
	input.LeftTunnel, input.RightTunnel = leftTunnel.String(), rightTunnel.String()
	input.LeftAllowed, input.RightAllowed = leftAllowed, rightAllowed

	leftPlan, _ := hex.DecodeString(input.LeftPlan)
	rightPlan, _ := hex.DecodeString(input.RightPlan)
	if bytes.Compare(leftPlan, rightPlan) > 0 {
		input.LeftPlan, input.RightPlan = input.RightPlan, input.LeftPlan
		input.LeftEndpointIP, input.RightEndpointIP = input.RightEndpointIP, input.LeftEndpointIP
		input.LeftPort, input.RightPort = input.RightPort, input.LeftPort
		input.LeftTunnel, input.RightTunnel = input.RightTunnel, input.LeftTunnel
		input.LeftAllowed, input.RightAllowed = input.RightAllowed, input.LeftAllowed
		leftPlan, rightPlan = rightPlan, leftPlan
		leftTunnel, rightTunnel = rightTunnel, leftTunnel
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Link{}, err
	}
	defer tx.Rollback()
	admin, err := networkGrant(ctx, tx, actor, true)
	if err != nil {
		return Link{}, err
	}
	leftMachine, err := draftLinkPlan(ctx, tx, leftPlan, actor, admin, input.Service)
	if err != nil {
		return Link{}, err
	}
	rightMachine, err := draftLinkPlan(ctx, tx, rightPlan, actor, admin, input.Service)
	if err != nil {
		return Link{}, err
	}
	if bytes.Equal(leftMachine, rightMachine) {
		return Link{}, ErrConflict
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT left_plan,right_plan FROM backbone_links UNION ALL SELECT left_plan,right_plan FROM routing_service_links) b WHERE left_plan=? AND right_plan=? FOR UPDATE`, leftPlan, rightPlan).Scan(&exists)
	if err == nil {
		return Link{}, ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Link{}, err
	}
	for _, end := range []struct {
		plan          []byte
		port          uint32
		local, remote netip.Addr
	}{
		{leftPlan, input.LeftPort, leftTunnel.Addr(), rightTunnel.Addr()}, {rightPlan, input.RightPort, rightTunnel.Addr(), leftTunnel.Addr()},
	} {
		var count, conflicts int
		if err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(l.port=? OR l.tunnel_ip=? OR r.tunnel_ip=?),0)
 FROM (`+allEnds+`) l JOIN (`+allEnds+`) r ON r.link_id=l.link_id AND r.plan_id<>l.plan_id WHERE l.plan_id=?`, end.port, end.local.AsSlice(), end.remote.AsSlice(), end.plan).Scan(&count, &conflicts); err != nil {
			return Link{}, err
		}
		if count >= 16 || conflicts != 0 {
			return Link{}, ErrConflict
		}
	}
	linkID, err := randomID()
	if err != nil {
		return Link{}, err
	}
	generation := uint64(1)
	var leftPublic, rightPublic []byte
	endTable := "wireguard_ends"
	if input.Service {
		endTable = "routing_service_ends"
		leftPublic, rightPublic, err = prepareServiceLink(ctx, tx, leftMachine, rightMachine, input)
		if err != nil {
			return Link{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO routing_service_links(id,left_plan,right_plan,mtu,key_generation) VALUES(?,?,?,?,?)`, linkID, leftPlan, rightPlan, input.MTU, generation)
		if err != nil {
			return Link{}, err
		}
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO backbone_links(id,left_plan,right_plan,enabled,bgp_enabled,mtu,cost,key_generation)
 VALUES(?,?,?,1,1,?,100,?)`, linkID, leftPlan, rightPlan, input.MTU, generation)
		if err != nil {
			return Link{}, err
		}
		_, leftPublic, err = s.wireGuardPrivate(linkID, leftPlan, generation)
		if err != nil {
			return Link{}, err
		}
		_, rightPublic, err = s.wireGuardPrivate(linkID, rightPlan, generation)
		if err != nil {
			return Link{}, err
		}
	}
	leftAllowedRaw, _ := json.Marshal(input.LeftAllowed)
	rightAllowedRaw, _ := json.Marshal(input.RightAllowed)
	for _, end := range []struct {
		plan, public []byte
		ip           string
		port         uint32
		tunnel       string
		allowed      []byte
	}{
		{leftPlan, leftPublic, input.LeftEndpointIP, input.LeftPort, input.LeftTunnel, leftAllowedRaw},
		{rightPlan, rightPublic, input.RightEndpointIP, input.RightPort, input.RightTunnel, rightAllowedRaw},
	} {
		endpoint := netip.MustParseAddr(end.ip)
		tunnel := netip.MustParsePrefix(end.tunnel).Addr().AsSlice()
		_, err = tx.ExecContext(ctx, `INSERT INTO `+endTable+`(id,link_id,plan_id,public_key,endpoint_ip,port,tunnel_ip,allowed_prefixes,left_plan,right_plan)
 VALUES(?,?,?,?,?,?,?,?,?,?)`, mustRandomID(), linkID, end.plan, end.public, endpoint.AsSlice(), end.port, tunnel, end.allowed, leftPlan, rightPlan)
		if err != nil {
			return Link{}, err
		}
	}
	for _, planID := range [][]byte{leftPlan, rightPlan} {
		digest, err := s.refreshReviewTx(ctx, tx, planID)
		if err != nil {
			return Link{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 SELECT ?,m.org_id,?,'routing.link.create',?,?,?,UTC_TIMESTAMP(6) FROM routing_plan_specs ps JOIN machines m ON m.id=ps.machine_id WHERE ps.plan_id=?`,
			mustRandomID(), actor, linkID, requestID(ctx), digest, planID); err != nil {
			return Link{}, err
		}
	}
	// Read both refreshed approval digests before another request can mutate the plans.
	links, err := topologyTx(ctx, tx, linkID)
	if err != nil {
		return Link{}, err
	}
	if len(links) != 1 {
		return Link{}, ErrConflict
	}
	if err = tx.Commit(); err != nil {
		return Link{}, err
	}
	return links[0], nil
}

func parseLinkAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !validPeerAddr(addr) {
		return netip.Addr{}, ErrInvalid
	}
	return addr, nil
}

func draftLinkPlan(ctx context.Context, tx *sql.Tx, plan []byte, actor string, admin, service bool) ([]byte, error) {
	var machine []byte
	var enabled, bgp bool
	var state string
	var approvals uint32
	err := tx.QueryRowContext(ctx, `SELECT ps.machine_id,p.enabled,p.bgp_enabled,c.state,
 (SELECT COUNT(DISTINCT a.reviewer_id) FROM change_approvals a WHERE a.change_id=c.id AND a.decision='approve' AND a.reviewer_id<>c.author_id)
 FROM router_plans p JOIN routing_plan_specs ps ON ps.plan_id=p.id JOIN change_sets c ON c.id=ps.change_id
 WHERE p.id=? AND (? OR c.author_id=UNHEX(?)) AND c.expires_at>UTC_TIMESTAMP(6) FOR UPDATE`, plan, admin, actor).Scan(&machine, &enabled, &bgp, &state, &approvals)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !enabled || !bgp && !service || state != "planned" || approvals != 0 {
		return nil, ErrConflict
	}
	return machine, nil
}

func (s *Service) ListTopology(ctx context.Context, actor string) ([]Link, error) {
	if !validID(actor) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	return topologyTx(ctx, tx, nil)
}

func topologyTx(ctx context.Context, tx *sql.Tx, linkID []byte) ([]Link, error) {
	query := `SELECT LOWER(HEX(b.id)),b.key_generation,b.mtu,b.service,
	l.plan_id,lps.machine_id,lps.change_id,lc.state,lc.plan_digest,lr.revision,l.endpoint_ip,l.port,l.tunnel_ip,l.allowed_prefixes,l.public_key,
 r.plan_id,rps.machine_id,rps.change_id,rc.state,rc.plan_digest,rr.revision,r.endpoint_ip,r.port,r.tunnel_ip,r.allowed_prefixes,r.public_key
 FROM (` + allLinks + `) b JOIN (` + allEnds + `) l ON l.link_id=b.id AND l.plan_id=b.left_plan
 JOIN (` + allEnds + `) r ON r.link_id=b.id AND r.plan_id=b.right_plan
 JOIN routing_plan_specs lps ON lps.plan_id=l.plan_id JOIN change_sets lc ON lc.id=lps.change_id
 JOIN router_plans lr ON lr.id=lps.plan_id
 JOIN routing_plan_specs rps ON rps.plan_id=r.plan_id JOIN change_sets rc ON rc.id=rps.change_id
 JOIN router_plans rr ON rr.id=rps.plan_id`
	var args []any
	if linkID != nil {
		query += " WHERE b.id=?"
		args = append(args, linkID)
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY b.id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []Link{}
	for rows.Next() {
		var link Link
		var generation uint64
		var legs [2]struct {
			plan, machine, change, digest, ip, tunnel, prefixRaw, public []byte
			state                                                        string
			revision                                                     uint64
			port                                                         uint32
		}
		if err := rows.Scan(&link.ID, &generation, &link.MTU, &link.Service,
			&legs[0].plan, &legs[0].machine, &legs[0].change, &legs[0].state, &legs[0].digest, &legs[0].revision,
			&legs[0].ip, &legs[0].port, &legs[0].tunnel, &legs[0].prefixRaw, &legs[0].public,
			&legs[1].plan, &legs[1].machine, &legs[1].change, &legs[1].state, &legs[1].digest, &legs[1].revision,
			&legs[1].ip, &legs[1].port, &legs[1].tunnel, &legs[1].prefixRaw, &legs[1].public); err != nil {
			return nil, err
		}
		link.Generation = strconv.FormatUint(generation, 10)
		parse := func(raw struct {
			plan, machine, change, digest, ip, tunnel, prefixRaw, public []byte
			state                                                        string
			revision                                                     uint64
			port                                                         uint32
		}) (LinkLeg, error) {
			ip, ok1 := netip.AddrFromSlice(raw.ip)
			tunnel, ok2 := netip.AddrFromSlice(raw.tunnel)
			if !ok1 || !ok2 || len(raw.machine) != 16 || len(raw.change) != 16 || len(raw.digest) != 32 {
				return LinkLeg{}, ErrInvalid
			}
			var prefixes []string
			if json.Unmarshal(raw.prefixRaw, &prefixes) != nil || len(raw.public) != 32 {
				return LinkLeg{}, ErrInvalid
			}
			sort.Strings(prefixes)
			return LinkLeg{PlanID: hex.EncodeToString(raw.plan), MachineID: hex.EncodeToString(raw.machine),
				ChangeID: hex.EncodeToString(raw.change), ChangeState: raw.state, Digest: hex.EncodeToString(raw.digest),
				Revision:   strconv.FormatUint(raw.revision, 10),
				EndpointIP: ip.String(), EndpointPort: raw.port,
				TunnelAddress: netip.PrefixFrom(tunnel, tunnel.BitLen()).String(), AllowedPrefixes: prefixes, PublicKey: hex.EncodeToString(raw.public)}, nil
		}
		link.Left, err = parse(legs[0])
		if err != nil {
			return nil, err
		}
		link.Right, err = parse(legs[1])
		if err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, rows.Err()
}
