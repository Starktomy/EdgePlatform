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
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
)

const (
	maxPlanInbounds    = 64
	maxPlanBindings    = 4096
	maxPlanRevocations = 4096
)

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
	Options       subscription.ClientOptions
	Requires114   bool
}

func loadPlacedEndpointsTx(ctx context.Context, tx *sql.Tx, machine []byte) ([]placedEndpoint, error) {
	rows, err := tx.QueryContext(ctx, `SELECT ep.id,ep.service_id,ep.host,ep.port,ep.transport,
 pl.listen_ip,pl.listen_port,pl.tls_certificate_sha256,pl.weight,
 s.protocol,s.link_transport,s.security_mode,s.flow_key,COALESCE(CAST(s.client_options AS CHAR),'{}'),
 JSON_CONTAINS(m.capabilities,JSON_QUOTE(?))
 FROM proxy_endpoint_placements pl
 JOIN machines m ON m.id=pl.machine_id
 JOIN proxy_endpoints ep ON ep.id=pl.endpoint_id
 JOIN proxy_services s ON s.id=ep.service_id
 JOIN endpoint_realms er ON er.endpoint_id=ep.id AND er.realm_id=UNHEX(?)
 WHERE pl.machine_id=? AND pl.enabled=TRUE
 ORDER BY ep.id`, policy.SingBox114Capability, SubscriptionRealmID, machine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]placedEndpoint, 0)
	for rows.Next() {
		var item placedEndpoint
		var rawOptions []byte
		var extensions bool
		if err := rows.Scan(&item.EndpointID, &item.ServiceID, &item.Host, &item.Port, &item.Transport,
			&item.ListenIP, &item.ListenPort, &item.CertSHA, &item.Weight,
			&item.Protocol, &item.LinkTransport, &item.SecurityMode, &item.FlowKey, &rawOptions, &extensions); err != nil {
			return nil, err
		}
		if len(item.EndpointID) != 16 || len(item.ServiceID) != 16 || len(item.ListenIP) != 4 ||
			item.ListenIP[0] != 127 || item.ListenIP[1] != 0 || item.ListenIP[2] != 0 || item.ListenIP[3] != 1 ||
			item.ListenPort < 1024 || item.Port == 0 || !subscription.ValidEndpointHost(item.Host, item.SecurityMode) ||
			item.Transport != subscription.EndpointTransport(item.LinkTransport) {
			return nil, ErrInvalid
		}
		profile := policy.Profile{Protocol: item.Protocol, Transport: item.LinkTransport, Security: item.SecurityMode, Flow: item.FlowKey}
		item.Options, err = subscription.ParseServiceOptions(profile, rawOptions)
		if err != nil || !item.Options.ValidForHost(item.Host) || item.Options.AlterID != 0 ||
			(item.Protocol == "shadowsocks" || item.Protocol == "shadowtls") && item.Options.Method == "" {
			return nil, ErrInvalid
		}
		item.Requires114 = item.Options.Requires114(profile)
		if !extensions && item.Requires114 {
			return nil, ruleError("singbox_capability_missing", "节点尚未上报 singbox_v114 能力，请先升级订阅代理节点", ErrConflict)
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

func buildInbound(item placedEndpoint, realm []byte, secret []byte) (*artifact.Inbound, error) {
	listenerTransport := artifact.Listener_TCP
	udp := subscription.EndpointTransport(item.LinkTransport) == "udp"
	if udp {
		listenerTransport = artifact.Listener_UDP
	}
	options := &artifact.SingBoxOptions{
		KernelTx: item.Options.KernelTx, KernelRx: item.Options.KernelRx,
		MultiplexEnabled: item.Options.MultiplexEnabled, MultiplexPadding: item.Options.MultiplexPadding,
		BrutalEnabled: item.Options.BrutalEnabled,
		// Service rates are relative to the client. The worker sends what
		// the client receives and vice versa.
		BrutalUpMbps: item.Options.BrutalDownMbps, BrutalDownMbps: item.Options.BrutalUpMbps,
	}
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
	case "shadowsocks", "shadowtls":
		options.Method = item.Options.Method
		options.ShadowtlsHandshakeServer = strings.ToLower(item.Options.ShadowTLSHandshakeServer)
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
		// Service rates are relative to the client. The server's upload cap is
		// the client's download cap and vice versa.
		options.UpMbps, options.DownMbps, options.Obfs = item.Options.DownMbps, item.Options.UpMbps, item.Options.Obfs
	case "hysteria2":
		m := item.Options.Masquerade
		options.MasqueradeType, options.MasqueradeDirectory, options.MasqueradeUrl = m.Type, m.Directory, m.URL
		options.MasqueradeStatus, options.MasqueradeContentType, options.MasqueradeContent = m.Status, m.ContentType, m.Content
		if item.Options.Obfs != "" {
			password, err := proxyidentity.Hysteria2ObfsPassword(secret, hex.EncodeToString(item.ServiceID))
			if err != nil {
				return nil, ErrInvalid
			}
			options.Obfs, options.ObfsPassword = item.Options.Obfs, password
		}
	case "tuic":
		options.CongestionControl = item.Options.CongestionControl
		options.ZeroRttHandshake = item.Options.ZeroRTTHandshake
	case "naive":
		options.CongestionControl = item.Options.CongestionControl
		// Cronet accepts bbr2, whereas the Naive HTTP/3 listener uses bbr.
		if options.CongestionControl == "bbr2" {
			options.CongestionControl = "bbr"
		}
	case "mieru":
		options.MieruTransport = strings.ToUpper(item.LinkTransport)
		options.TrafficPattern = item.Options.TrafficPattern
	}
	if item.SecurityMode == "tls" {
		in.SealedCertificateRef = bytes.Clone(item.CertSHA)
		if item.Options.ECHPublicName != "" {
			_, key, err := proxyidentity.DeriveECH(secret, item.ServiceID, item.Options.ECHPublicName)
			if err != nil {
				return nil, ErrInvalid
			}
			options.EchKey = key
		}
	}
	if item.SecurityMode == "reality" {
		privateKey, publicKey, _, err := realityMaterial(secret, item.ServiceID)
		if err != nil || item.Options.RealityPublicKey != publicKey || item.Options.RealityShortID == "" {
			return nil, ErrInvalid
		}
		serverName := item.Options.ServerName
		options.RealityPrivateKey = privateKey
		options.RealityShortId = []string{item.Options.RealityShortID}
		options.RealityMaxTimeDifference = item.Options.RealityMaxTimeDifference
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
		if generation == 0 {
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
			if (protocol == "shadowsocks" || protocol == "shadowtls") && endpointMethod[endpoint] != group.method {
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
		principalHex := hex.EncodeToString(group.principal)
		material, err := proxyidentity.WorkerMaterial(group.protocol, group.method, secret, principalHex, principalHex, group.generation)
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
	plan, _, err := buildPlanTx(ctx, tx, machine, revision, now, expires, secret)
	return plan, err
}

func buildPlanTx(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64, now, expires time.Time, secret []byte) (*artifact.ProxyPlan, bool, error) {
	if len(machine) != 16 || revision == 0 || len(secret) < 32 || !expires.After(now) {
		return nil, false, ErrInvalid
	}
	revocations, err := loadRevocationsTx(ctx, tx, machine, now)
	if err != nil {
		return nil, false, err
	}
	placed, err := loadPlacedEndpointsTx(ctx, tx, machine)
	if err != nil {
		return nil, false, err
	}
	realm := mustDecode(SubscriptionRealmID)
	plan := &artifact.ProxyPlan{Inbounds: make([]*artifact.Inbound, 0, len(placed))}
	endpointProtocol := make(map[string]string, len(placed))
	endpointMethod := make(map[string]string, len(placed))
	var requires114 bool
	for _, item := range placed {
		requires114 = requires114 || item.Requires114
		inbound, err := buildInbound(item, realm, secret)
		if err != nil {
			return nil, false, err
		}
		plan.Inbounds = append(plan.Inbounds, inbound)
		key := hex.EncodeToString(item.EndpointID)
		endpointProtocol[key] = item.Protocol
		endpointMethod[key] = item.Options.Method
	}
	bindings, err := buildBindingsTx(ctx, tx, machine, now, expires, secret,
		endpointProtocol, endpointMethod)
	if err != nil {
		return nil, false, err
	}
	revoke := make([]*access.Revocation, 0, len(revocations))
	for _, item := range revocations {
		revoke = append(revoke, &access.Revocation{
			CredentialId: bytes.Clone(item.credential), DenyThroughGeneration: item.through,
			CloseExisting: item.forceClose, DeadlineMs: item.deadline,
		})
	}
	bindings, err = applyQuotaHandoff(ctx, tx, machine, bindings)
	if err != nil {
		return nil, false, err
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
			return nil, false, grantErr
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
		return nil, false, err
	}
	if len(plan.Inbounds) == 0 || len(plan.Inbounds) > maxPlanInbounds {
		return nil, false, ErrInvalid
	}
	return plan, requires114, nil
}

func targetForMachine(machine []byte) *pb.Target {
	return &pb.Target{Module: pb.Module_PROXY, ResourceId: bytes.Clone(machine), AssignmentId: bytes.Clone(machine)}
}
