package provision

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/apps/api/internal/subscription"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/netpolicy"
	"edge.local/platform/contracts/proxyidentity"
)

const (
	maxPlanInbounds    = 64
	maxPlanBindings    = 4096
	maxPlanRevocations = 4096
)

type serviceOptions struct {
	ServerName        string
	WSPath            string
	GRPCService       string
	HTTPPath          string
	Method            string
	VMessSecurity     string
	Obfs              string
	CongestionControl string
	UDPRelayMode      string
	TrafficPattern    string
	Multiplexing      string
	RealityPublicKey  string
	RealityShortID    string
	AlterID           uint32
	UpMbps            uint32
	DownMbps          uint32
}

func parseStoredOptions(protocol string, raw []byte) (serviceOptions, error) {
	var out serviceOptions
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if subscription.ValidateClientOptions(protocol, raw) != nil {
		return out, ErrInvalid
	}
	values, err := canonicalOptionObject(raw)
	if err != nil {
		return out, err
	}
	for key, target := range map[string]*string{
		"server_name": &out.ServerName, "ws_path": &out.WSPath, "grpc_service": &out.GRPCService,
		"http_path": &out.HTTPPath, "method": &out.Method, "security": &out.VMessSecurity,
		"obfs": &out.Obfs, "congestion_control": &out.CongestionControl,
		"udp_relay_mode": &out.UDPRelayMode, "traffic_pattern": &out.TrafficPattern,
		"multiplexing": &out.Multiplexing, "reality_public_key": &out.RealityPublicKey,
		"reality_short_id": &out.RealityShortID,
	} {
		value, present, err := optionString(values, key)
		if err != nil {
			return out, err
		}
		if present {
			*target = value
		}
	}
	if value, present, err := optionUint(values, "alter_id"); err != nil {
		return out, err
	} else if present {
		if value > 65535 {
			return out, ErrInvalid
		}
		out.AlterID = uint32(value)
	}
	if value, present, err := optionUint(values, "up_mbps"); err != nil {
		return out, err
	} else if present {
		if value > 1_000_000 {
			return out, ErrInvalid
		}
		out.UpMbps = uint32(value)
	}
	if value, present, err := optionUint(values, "down_mbps"); err != nil {
		return out, err
	} else if present {
		if value > 1_000_000 {
			return out, ErrInvalid
		}
		out.DownMbps = uint32(value)
	}
	if protocol == "shadowsocks" && out.Method == "" {
		return out, ErrInvalid
	}
	if protocol == "hysteria" && (out.UpMbps == 0 || out.DownMbps == 0) {
		return out, ErrInvalid
	}
	if serviceOptionsHaveForbiddenTransport(protocol, out) {
		return out, ErrInvalid
	}
	return out, nil
}

func serviceOptionsHaveForbiddenTransport(protocol string, options serviceOptions) bool {
	switch protocol {
	case "vless", "vmess", "trojan":
		return false
	default:
		return options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != ""
	}
}

type placedEndpoint struct {
	EndpointID    []byte
	ServiceID     []byte
	Host          string
	Port          uint16
	Transport     string
	ListenIP      []byte
	ListenPort    uint16
	CertSHA       []byte
	Weight        uint32
	Protocol      string
	LinkTransport string
	SecurityMode  string
	FlowKey       string
	Options       serviceOptions
}

func loadPlacedEndpointsTx(ctx context.Context, tx *sql.Tx, machine []byte) ([]placedEndpoint, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ep.id,ep.service_id,ep.host,ep.port,ep.transport,
 pl.listen_ip,pl.listen_port,pl.tls_certificate_sha256,pl.weight,
 s.protocol,s.link_transport,s.security_mode,s.flow_key,COALESCE(CAST(s.client_options AS CHAR),'{}')
 FROM proxy_endpoint_placements pl
 JOIN proxy_endpoints ep ON ep.id=pl.endpoint_id
 JOIN proxy_services s ON s.id=ep.service_id
 JOIN endpoint_realms er ON er.endpoint_id=ep.id AND er.realm_id=UNHEX(?)
 WHERE pl.machine_id=? AND pl.enabled=TRUE
 ORDER BY ep.id`, SubscriptionRealmID, machine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]placedEndpoint, 0)
	for rows.Next() {
		var item placedEndpoint
		var rawOptions string
		if err := rows.Scan(&item.EndpointID, &item.ServiceID, &item.Host, &item.Port, &item.Transport,
			&item.ListenIP, &item.ListenPort, &item.CertSHA, &item.Weight,
			&item.Protocol, &item.LinkTransport, &item.SecurityMode, &item.FlowKey, &rawOptions); err != nil {
			return nil, err
		}
		if len(item.EndpointID) != 16 || len(item.ServiceID) != 16 || len(item.ListenIP) != 4 ||
			item.ListenIP[0] != 127 || item.ListenIP[1] != 0 || item.ListenIP[2] != 0 || item.ListenIP[3] != 1 ||
			item.ListenPort < 1024 || item.Port == 0 || !subscriptionProtocols[item.Protocol] ||
			!subscription.ValidEndpointHost(item.Host, item.SecurityMode) ||
			!validServiceShape(item.Protocol, item.LinkTransport, item.SecurityMode, item.FlowKey) {
			return nil, ErrInvalid
		}
		item.Options, err = parseStoredOptions(item.Protocol, []byte(rawOptions))
		if err != nil {
			return nil, err
		}
		if item.SecurityMode == "tls" && len(item.CertSHA) != 32 {
			return nil, ErrInvalid
		}
		if item.SecurityMode != "tls" && len(item.CertSHA) != 0 {
			return nil, ErrInvalid
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ruleError("no_placements", "节点没有启用的代理入口", ErrConflict)
	}
	if len(out) > maxPlanInbounds {
		return nil, ruleError("too_many_inbounds", "单节点代理入口数量超过上限", ErrConflict)
	}
	return out, nil
}

func listenerForEndpoint(item placedEndpoint) (artifact.Listener_Transport, bool, error) {
	switch item.Protocol {
	case "hysteria", "hysteria2", "tuic":
		if item.LinkTransport != "quic" {
			return artifact.Listener_UNKNOWN, false, ErrInvalid
		}
		return artifact.Listener_UDP, true, nil
	case "shadowsocks", "mieru":
		if item.LinkTransport == "udp" {
			return artifact.Listener_UDP, true, nil
		}
		if item.LinkTransport == "tcp" {
			return artifact.Listener_TCP, false, nil
		}
		return artifact.Listener_UNKNOWN, false, ErrInvalid
	case "vless", "vmess", "trojan", "naive", "anytls":
		return artifact.Listener_TCP, false, nil
	default:
		return artifact.Listener_UNKNOWN, false, ErrInvalid
	}
}

func buildInbound(item placedEndpoint, realm []byte, secret []byte) (*artifact.Inbound, error) {
	listenerTransport, udp, err := listenerForEndpoint(item)
	if err != nil {
		return nil, err
	}
	options := &artifact.SingBoxOptions{}
	in := &artifact.Inbound{
		EndpointId: bytes.Clone(item.EndpointID), RealmId: bytes.Clone(realm),
		Listener: &artifact.Listener{
			Address: bytes.Clone(item.ListenIP), Port: uint32(item.ListenPort), Transport: listenerTransport,
		},
		Protocol: item.Protocol, LinkTransport: item.LinkTransport, SecurityMode: item.SecurityMode,
		FlowKey: item.FlowKey, Udp: udp, RequireDisconnect: true, RequireAccounting: true, Singbox: options,
	}
	switch item.LinkTransport {
	case "ws":
		options.WsPath = item.Options.WSPath
	case "grpc":
		options.GrpcService = item.Options.GRPCService
	case "http", "httpupgrade":
		options.HttpPath = item.Options.HTTPPath
	}
	switch item.Protocol {
	case "shadowsocks":
		options.Method = item.Options.Method
		if strings.HasPrefix(item.Options.Method, "2022-") {
			password, err := proxyidentity.ShadowsocksServerPassword(secret, hex.EncodeToString(item.ServiceID), item.Options.Method)
			if err != nil {
				return nil, ErrInvalid
			}
			options.ServerPassword = password
		}
	case "vmess":
		options.AlterId = item.Options.AlterID
	case "hysteria":
		options.UpMbps, options.DownMbps, options.Obfs = item.Options.UpMbps, item.Options.DownMbps, item.Options.Obfs
	case "tuic":
		options.CongestionControl = item.Options.CongestionControl
	case "mieru":
		options.MieruTransport = strings.ToUpper(item.LinkTransport)
		options.TrafficPattern = item.Options.TrafficPattern
	}
	if item.SecurityMode == "tls" {
		in.SealedCertificateRef = bytes.Clone(item.CertSHA)
	}
	if item.SecurityMode == "reality" {
		privateKey, _, derivedShortID, err := realityMaterial(secret, item.ServiceID)
		if err != nil {
			return nil, err
		}
		serverName := item.Options.ServerName
		if !netpolicy.DNSName(strings.ToLower(serverName)) {
			return nil, ErrInvalid
		}
		shortID := item.Options.RealityShortID
		if shortID == "" {
			shortID = derivedShortID
		}
		options.RealityPrivateKey = privateKey
		options.RealityShortId = []string{shortID}
		options.RealityHandshakeServer = serverName
		options.RealityHandshakePort = 443
		options.RealityServerName = serverName
	}
	return in, nil
}

type accessAggregate struct {
	principal           []byte
	entitlement         []byte
	policyID            []byte
	generation          uint64
	entitlementRevision uint64
	protocol            string
	validUntil          int64
	method              string
	endpoints           map[string][]byte
}

type revocationAggregate struct {
	credential []byte
	through    uint64
	forceClose bool
	deadline   int64
}

// Indexed snapshots name the exact credentials a worker may still use. For
// releases predating that index, keep a conservative upper bound derived
// from grants issued to this assignment until the signed snapshots expire.
// The permanent central revocation check also applies to every new binding.
func loadRevocationsTx(ctx context.Context, tx *sql.Tx, machine []byte, now time.Time) ([]revocationAggregate, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ar.credential_id,MAX(ar.through_generation),MAX(ar.force_close),
 MIN(TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',ar.deadline) DIV 1000)
 FROM (
 SELECT b.credential_id,b.generation FROM proxy_release_bindings b
 WHERE b.assignment_id=? AND b.valid_until>?
 UNION
 SELECT v.credential_id,v.generation FROM quota_grants g
 JOIN proxy_principals p ON p.entitlement_id=g.entitlement_id AND p.project_id=g.project_id
 JOIN credential_versions v ON v.principal_id=p.id
 WHERE g.assignment_id=? AND p.kind='subscription' AND p.realm_id=UNHEX(?)
 AND EXISTS (SELECT 1 FROM singbox_releases r WHERE r.machine_id=? AND r.bindings_indexed=FALSE AND r.expires_at>?)
 ) issued
 STRAIGHT_JOIN access_revocations ar ON ar.credential_id=issued.credential_id AND ar.through_generation>=issued.generation
 GROUP BY ar.credential_id ORDER BY ar.credential_id LIMIT ?`, machine, now, machine, SubscriptionRealmID, machine, now, maxPlanRevocations+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]revocationAggregate, 0)
	for rows.Next() {
		var item revocationAggregate
		if err := rows.Scan(&item.credential, &item.through, &item.forceClose, &item.deadline); err != nil {
			return nil, err
		}
		if len(item.credential) != 16 || item.through == 0 {
			return nil, ErrInvalid
		}
		out = append(out, item)
		if len(out) > maxPlanRevocations {
			return nil, ruleError("too_many_revocations", "单节点撤销水位数量超过上限", ErrConflict)
		}
	}
	return out, rows.Err()
}

func buildBindingsTx(ctx context.Context, tx *sql.Tx, machine []byte, now, expires time.Time,
	secret []byte, endpointProtocol map[string]string, endpointMethod map[string]string) ([]*access.Binding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.entitlement_id)),v.generation,e.revision,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',v.valid_until) DIV 1000,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',c.valid_until) DIV 1000,
 MAX(TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',gr.valid_until) DIV 1000),
 LOWER(HEX(ep.id)),s.protocol,
 (SELECT pp.id FROM proxy_policies pp WHERE pp.principal_id=p.id ORDER BY pp.revision DESC LIMIT 1)
 FROM proxy_principals p
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
  AND v.generation=(SELECT MAX(v2.generation) FROM credential_versions v2
   WHERE v2.principal_id=p.id AND v2.credential_id=p.id AND v2.revoked_at IS NULL)
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind='subscription'
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN proxy_group_rights gr ON gr.entitlement_id=p.entitlement_id AND gr.valid_until>?
 JOIN proxy_group_members gm ON gm.group_id=gr.group_id
 JOIN proxy_endpoint_placements pl ON pl.endpoint_id=gm.endpoint_id AND pl.machine_id=? AND pl.enabled=TRUE
 JOIN proxy_endpoints ep ON ep.id=pl.endpoint_id
 JOIN proxy_services s ON s.id=ep.service_id
 JOIN endpoint_realms er ON er.endpoint_id=ep.id AND er.realm_id=UNHEX(?)
 WHERE p.kind='subscription' AND p.realm_id=UNHEX(?)
 AND v.revoked_at IS NULL AND v.valid_until>?
 AND NOT EXISTS(SELECT 1 FROM access_revocations ar WHERE ar.credential_id=v.credential_id AND ar.through_generation>=v.generation)
 AND e.state='active' AND c.state='active' AND c.valid_until>?
 AND er.realm_id=UNHEX(?)
 GROUP BY p.id,p.entitlement_id,v.generation,e.revision,v.valid_until,c.valid_until,ep.id,s.protocol`,
		now, machine, SubscriptionRealmID, SubscriptionRealmID, now, now, SubscriptionRealmID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nowMs := now.UnixMilli()
	expiresMs := expires.UnixMilli()
	groups := make(map[string]*accessAggregate)
	for rows.Next() {
		var principal, entitlement, endpoint string
		var policyID []byte
		var generation, entitlementRevision uint64
		var credentialUntil, contractUntil, rightUntil int64
		var protocol string
		if err := rows.Scan(&principal, &entitlement, &generation, &entitlementRevision, &credentialUntil, &contractUntil,
			&rightUntil, &endpoint, &protocol, &policyID); err != nil {
			return nil, err
		}
		if len(policyID) != 0 && len(policyID) != 16 {
			return nil, ErrInvalid
		}
		if generation == 0 || !subscriptionProtocols[protocol] {
			continue
		}
		until := min(credentialUntil, contractUntil, rightUntil, expiresMs)
		if until <= nowMs {
			continue
		}
		key := principal + "\x00" + protocol
		group := groups[key]
		if group == nil {
			group = &accessAggregate{
				principal: mustDecode(principal), entitlement: mustDecode(entitlement), generation: generation, entitlementRevision: entitlementRevision,
				policyID: bytes.Clone(policyID), protocol: protocol, validUntil: until, endpoints: make(map[string][]byte),
			}
			if endpointProtocol[endpoint] != protocol {
				return nil, ErrInvalid
			}
			group.method = endpointMethod[endpoint]
			groups[key] = group
		} else {
			if generation != group.generation || entitlementRevision != group.entitlementRevision || entitlement != hex.EncodeToString(group.entitlement) ||
				endpointProtocol[endpoint] != protocol || !bytes.Equal(policyID, group.policyID) {
				return nil, ErrInvalid
			}
			if until < group.validUntil {
				group.validUntil = until
			}
			if protocol == "shadowsocks" && endpointMethod[endpoint] != group.method {
				return nil, ruleError("protocol_option_conflict", "同一主体同一协议的 Shadowsocks 方法不一致", ErrConflict)
			}
		}
		if _, exists := group.endpoints[endpoint]; !exists {
			raw, err := decodeID(endpoint)
			if err != nil {
				return nil, ErrInvalid
			}
			group.endpoints[endpoint] = raw
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(groups) > maxPlanBindings {
		return nil, ruleError("too_many_bindings", "单节点订阅身份数量超过上限", ErrConflict)
	}
	ordered := make([]*accessAggregate, 0, len(groups))
	for _, group := range groups {
		ordered = append(ordered, group)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if cmp := bytes.Compare(ordered[i].principal, ordered[j].principal); cmp != 0 {
			return cmp < 0
		}
		return ordered[i].protocol < ordered[j].protocol
	})
	out := make([]*access.Binding, 0, len(ordered))
	policyIDs := make([][]byte, 0, len(ordered))
	for _, group := range ordered {
		policyIDs = append(policyIDs, group.policyID)
	}
	policies, err := proxycontrol.LoadPoliciesTx(ctx, tx, policyIDs)
	if err != nil {
		return nil, err
	}
	for _, group := range ordered {
		method := ""
		if group.protocol == "shadowsocks" {
			method = group.method
		}
		principalHex := hex.EncodeToString(group.principal)
		material, err := proxyidentity.WorkerMaterial(group.protocol, method, secret, principalHex, principalHex, group.generation)
		if err != nil {
			return nil, ErrInvalid
		}
		keys := make([]string, 0, len(group.endpoints))
		for key := range group.endpoints {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		endpoints := make([][]byte, 0, len(keys))
		for _, key := range keys {
			endpoints = append(endpoints, bytes.Clone(group.endpoints[key]))
		}
		var embedded *access.AccessPolicy
		if len(group.policyID) == 16 {
			var key [16]byte
			copy(key[:], group.policyID)
			embedded = policies[key]
			if embedded == nil {
				return nil, ruleError("access_policy_missing", "订阅访问策略不存在", ErrConflict)
			}
		}
		out = append(out, &access.Binding{
			PrincipalId: bytes.Clone(group.principal), CredentialId: bytes.Clone(group.principal),
			Generation: group.generation, EntitlementId: bytes.Clone(group.entitlement),
			EntitlementRevision: group.entitlementRevision,
			AccessPolicyId:      bytes.Clone(group.policyID),
			AccessPolicy:        embedded,
			RealmId:             mustDecode(SubscriptionRealmID), EndpointIds: endpoints,
			ValidFromMs: now.Add(-5 * time.Second).UnixMilli(), ValidUntilMs: group.validUntil,
			Identity: &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{
				Protocol: group.protocol, SealedMaterial: material,
			}},
		})
	}
	return out, nil
}

// BuildPlanTx produces one immutable full-snapshot ProxyPlan inside the
// caller's transaction. All rows are read through that transaction so the
// snapshot is internally consistent with the published revision.
func BuildPlanTx(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64, now, expires time.Time, secret []byte) (*artifact.ProxyPlan, error) {
	if len(machine) != 16 || revision == 0 || len(secret) < 32 || !expires.After(now) {
		return nil, ErrInvalid
	}
	revocations, err := loadRevocationsTx(ctx, tx, machine, now)
	if err != nil {
		return nil, err
	}
	placed, err := loadPlacedEndpointsTx(ctx, tx, machine)
	if err != nil {
		return nil, err
	}
	realm := mustDecode(SubscriptionRealmID)
	plan := &artifact.ProxyPlan{Inbounds: make([]*artifact.Inbound, 0, len(placed))}
	endpointProtocol := make(map[string]string, len(placed))
	endpointMethod := make(map[string]string, len(placed))
	for _, item := range placed {
		inbound, err := buildInbound(item, realm, secret)
		if err != nil {
			return nil, err
		}
		plan.Inbounds = append(plan.Inbounds, inbound)
		key := hex.EncodeToString(item.EndpointID)
		endpointProtocol[key] = item.Protocol
		endpointMethod[key] = item.Options.Method
	}
	bindings, err := buildBindingsTx(ctx, tx, machine, now, expires, secret,
		endpointProtocol, endpointMethod)
	if err != nil {
		return nil, err
	}
	revoke := make([]*access.Revocation, 0, len(revocations))
	for _, item := range revocations {
		revoke = append(revoke, &access.Revocation{
			CredentialId: bytes.Clone(item.credential), DenyThroughGeneration: item.through,
			CloseExisting: item.forceClose, DeadlineMs: item.deadline,
		})
	}
	grants := make([]*access.Grant, 0)
	allowed := make(map[string]bool)
	seenEntitlement := make(map[string]bool)
	for _, binding := range bindings {
		key := string(binding.EntitlementId)
		if seenEntitlement[key] {
			continue
		}
		seenEntitlement[key] = true
		grant, grantErr := metering.AllocateGrantTx(ctx, tx, machine, binding.EntitlementId, now, expires)
		if grantErr != nil {
			return nil, grantErr
		}
		if grant != nil {
			grants = append(grants, grant)
			allowed[key] = true
		}
	}
	filtered := bindings[:0]
	for _, binding := range bindings {
		if allowed[string(binding.EntitlementId)] {
			filtered = append(filtered, binding)
		}
	}
	plan.Access = &access.AccessBundle{
		AssignmentId: bytes.Clone(machine), BaseRevision: 0, Revision: revision, FullSnapshot: true,
		ExpiresAtMs: expires.UnixMilli(), Upsert: filtered, Grants: grants, Revoke: revoke,
	}
	if err := proxycontrol.ApplyEgressTx(ctx, tx, machine, plan); err != nil {
		return nil, err
	}
	if len(plan.Inbounds) == 0 || len(plan.Inbounds) > maxPlanInbounds {
		return nil, ErrInvalid
	}
	return plan, nil
}

func targetForMachine(machine []byte) *pb.Target {
	return &pb.Target{Module: pb.Module_PROXY, ResourceId: bytes.Clone(machine), AssignmentId: bytes.Clone(machine)}
}
