package subscription

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/proxyidentity"
)

type readyEndpoint struct {
	ID            string
	Host          string
	Port          uint16
	Transport     string
	ServiceID     string
	ServiceName   string
	Protocol      string
	LinkTransport string
	SecurityMode  string
	FlowKey       string
	ClientOptions sql.NullString
}

// Group once per principal and service. A healthy node counts only if its
// active snapshot actually contains this credential, endpoint and live grant.
func readyByPrincipal(ctx context.Context, tx *sql.Tx, principals []string) (map[string][]readyEndpoint, error) {
	out := make(map[string][]readyEndpoint, len(principals))
	if len(principals) == 0 {
		return out, nil
	}
	args := []any{policy.SingBox114Capability, SubscriptionRealmID}
	for _, id := range principals {
		args = append(args, id)
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT LOWER(HEX(p.id)),m.id,s.min_ready,
 LOWER(HEX(e.id)),e.host,e.port,e.transport,LOWER(HEX(s.id)),s.name,s.protocol,s.link_transport,s.security_mode,s.flow_key,
 COALESCE(CAST(s.client_options AS CHAR),'{}'),COALESCE(ax.host,''),COALESCE(ax.port,0)
 FROM proxy_principals p
 JOIN credential_versions v ON v.credential_id=p.id AND v.principal_id=p.id AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 AND v.generation=(SELECT MAX(x.generation) FROM credential_versions x WHERE x.credential_id=p.id)
 JOIN proxy_group_rights gr ON gr.entitlement_id=p.entitlement_id AND gr.valid_until>UTC_TIMESTAMP(6)
 JOIN proxy_group_members gm ON gm.group_id=gr.group_id
 JOIN proxy_endpoints e ON e.id=gm.endpoint_id
 JOIN proxy_services s ON s.id=e.service_id
 JOIN endpoint_realms er ON er.endpoint_id=e.id AND er.realm_id=p.realm_id
 JOIN proxy_endpoint_targets t ON t.endpoint_id=e.id AND t.weight>0 AND t.ready_until>UTC_TIMESTAMP(6)
 JOIN assignments a ON a.id=t.assignment_id AND a.module=4 AND a.active_rev>0
 AND a.active_rev=a.desired_rev AND a.retired_at IS NULL AND a.state='active'
 JOIN proxy_release_bindings b ON b.assignment_id=a.id AND b.revision=a.active_rev AND b.endpoint_id=e.id
 AND b.principal_id=p.id AND b.credential_id=v.credential_id AND b.generation=v.generation AND b.valid_until>UTC_TIMESTAMP(6)
 JOIN quota_grants g ON g.id=b.grant_id AND g.assignment_id=a.id AND g.entitlement_id=p.entitlement_id
 AND g.state='active' AND g.consumed<g.reserved AND g.expires_at>UTC_TIMESTAMP(6)
 JOIN machines m ON m.id=a.machine_id AND m.lifecycle='online'
 AND (JSON_CONTAINS(m.capabilities,JSON_QUOTE(?)) OR NOT EXISTS(
 SELECT 1 FROM singbox_releases sr WHERE sr.machine_id=m.id AND sr.revision=a.active_rev AND sr.requires_v114=TRUE))
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest
 AND mc.auth_epoch=m.auth_epoch AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)
 LEFT JOIN proxy_nodes nd ON nd.endpoint_id=e.id AND nd.machine_id=m.id
 LEFT JOIN proxy_node_aliases ax ON ax.node_id=nd.id
 WHERE NOT EXISTS (SELECT 1 FROM proxy_node_migrations x WHERE x.endpoint_id=e.id
 AND IF(x.switched_at IS NULL,x.target_machine_id,x.source_machine_id)=m.id)
 AND p.kind='subscription' AND p.realm_id=UNHEX(?) AND p.id IN (`+strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(principals)), ",")+`)
 AND e.published_revision IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM access_revocations ar WHERE ar.credential_id=v.credential_id AND ar.through_generation>=v.generation)
 AND (s.security_mode<>'none' OR (LENGTH(INET6_ATON(e.host))=4 AND LEFT(INET6_ATON(e.host),1)=X'7F')
 OR INET6_ATON(e.host)=INET6_ATON('::1'))
 ORDER BY p.id,s.name,s.id,e.host,e.port,e.transport,e.id,ax.host,ax.port`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var current, service, previous string
	var minimum int
	var endpoints []readyEndpoint
	machines := map[string]struct{}{}
	flush := func() {
		if len(endpoints) > 0 && len(machines) >= minimum {
			out[current] = append(out[current], endpoints...)
		}
		endpoints = endpoints[:0]
		clear(machines)
		previous = ""
	}
	for rows.Next() {
		var principal, machine, aliasHost string
		var aliasPort uint16
		var item readyEndpoint
		var required int
		if err := rows.Scan(&principal, &machine, &required, &item.ID, &item.Host, &item.Port, &item.Transport,
			&item.ServiceID, &item.ServiceName, &item.Protocol, &item.LinkTransport, &item.SecurityMode, &item.FlowKey, &item.ClientOptions, &aliasHost, &aliasPort); err != nil {
			return nil, err
		}
		if principal != current || item.ServiceID != service {
			flush()
			current, service, minimum = principal, item.ServiceID, required
		}
		if !ValidEndpointHost(item.Host, item.SecurityMode) {
			continue
		}
		machines[machine] = struct{}{}
		if previous != item.ID {
			endpoints = append(endpoints, item)
			previous = item.ID
		}
		// Aliases are emitted only for a specific eligible machine. They
		// cannot add independent capacity or bypass the primary endpoint's
		// credential, group, grant or minimum-ready checks.
		if aliasHost != "" && aliasPort > 0 && ValidEndpointHost(aliasHost, item.SecurityMode) {
			opts, err := ParseServiceOptions(policy.Profile{Protocol: item.Protocol, Transport: item.LinkTransport, Security: item.SecurityMode, Flow: item.FlowKey}, []byte(item.ClientOptions.String))
			if err != nil || !opts.ValidForHost(aliasHost) || item.SecurityMode == "tls" && opts.ServerName == "" && !strings.EqualFold(item.Host, aliasHost) {
				continue
			}
			item.Host, item.Port = aliasHost, aliasPort
			endpoints = append(endpoints, item)
		}
	}
	flush()
	return out, rows.Err()
}

// ValidEndpointHost keeps TLS-free VLESS and VMess endpoints local even
// when a catalog was imported from an older installation. Do not resolve
// names or accept IPv4-mapped addresses to establish loopback identity.
func ValidEndpointHost(host, security string) bool {
	if security == "none" {
		ip, err := netip.ParseAddr(host)
		return err == nil && !ip.Is4In6() && ip.Zone() == "" && ip.IsLoopback()
	}
	return validPublicHost(host)
}

func validPublicHost(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 253 || !utf8.ValidString(value) ||
		strings.ContainsAny(value, "/\\?@# \t\r\n") || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	if net.ParseIP(value) != nil {
		return true
	}
	if strings.Contains(value, ":") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func endpointTag(name string, index int, used map[string]bool) string {
	var b strings.Builder
	for _, c := range name {
		if b.Len() >= 48 {
			break
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteRune(c)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	tag := strings.Trim(b.String(), "-._")
	if tag == "" {
		tag = "endpoint-" + strconv.Itoa(index+1)
	}
	original := tag
	for suffix := 2; used[tag]; suffix++ {
		tag = original + "-" + strconv.Itoa(suffix)
	}
	used[tag] = true
	return tag
}

func tlsFor(secret []byte, e readyEndpoint, o ClientOptions) (map[string]any, bool) {
	switch e.SecurityMode {
	case "tls":
		name := o.ServerName
		if name == "" {
			name = e.Host
		}
		tls := map[string]any{"enabled": true, "server_name": name}
		if e.Protocol == "tuic" || e.Protocol == "hysteria" || e.Protocol == "hysteria2" {
			tls["alpn"] = []string{"h3"}
		}
		if o.ECHPublicName != "" {
			serviceID, err := hex.DecodeString(e.ServiceID)
			if err != nil {
				return nil, false
			}
			config, _, err := proxyidentity.DeriveECH(secret, serviceID, o.ECHPublicName)
			if err != nil {
				return nil, false
			}
			tls["ech"] = map[string]any{"enabled": true, "config": []string{config}}
		}
		return tls, true
	case "reality":
		if o.RealityPublicKey == "" || o.RealityShortID == "" {
			return nil, false
		}
		return map[string]any{
			"enabled": true, "server_name": o.ServerName,
			"utls":    map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality": map[string]any{"enabled": true, "public_key": o.RealityPublicKey, "short_id": o.RealityShortID},
		}, true
	default:
		return nil, true
	}
}

// Build client credentials from the same typed material used for the worker.
// The public outbound allowlist deliberately excludes server-only settings.
func (s *Service) outboundsFor(e readyEndpoint, principal string, generation uint64, index int, used map[string]bool) []map[string]any {
	p := policy.Profile{Protocol: e.Protocol, Transport: e.LinkTransport, Security: e.SecurityMode, Flow: e.FlowKey}
	o, err := ParseServiceOptions(p, []byte(e.ClientOptions.String))
	if err != nil || e.Port == 0 || e.Transport != EndpointTransport(e.LinkTransport) ||
		!ValidEndpointHost(e.Host, e.SecurityMode) || !o.ValidForHost(e.Host) {
		return nil
	}
	tls, ok := tlsFor(s.secret, e, o)
	if !ok {
		return nil
	}
	if (e.Protocol == "shadowsocks" || e.Protocol == "shadowtls") && o.Method == "" {
		o.Method = DefaultShadowsocksMethod
	}
	material, err := proxyidentity.WorkerMaterial(e.Protocol, o.Method, s.secret, principal, principal, generation)
	if err != nil {
		return nil
	}
	out := map[string]any{"type": e.Protocol, "server": e.Host, "server_port": e.Port}
	if tls != nil {
		out["tls"] = tls
	}
	switch e.LinkTransport {
	case "ws":
		out["transport"] = map[string]any{"type": "ws", "path": o.WSPath}
	case "grpc":
		out["transport"] = map[string]any{"type": "grpc", "service_name": o.GRPCService}
	case "http", "httpupgrade":
		out["transport"] = map[string]any{"type": e.LinkTransport, "path": o.HTTPPath}
	}
	if o.MultiplexEnabled {
		mux := map[string]any{"enabled": true, "protocol": "smux", "padding": o.MultiplexPadding}
		if o.BrutalEnabled {
			mux["brutal"] = map[string]any{"enabled": true, "up_mbps": o.BrutalUpMbps, "down_mbps": o.BrutalDownMbps}
		}
		out["multiplex"] = mux
	}
	var outer map[string]any
	switch e.Protocol {
	case "vless":
		out["uuid"] = string(material)
		if e.FlowKey != "" {
			out["flow"] = e.FlowKey
		}
	case "vmess":
		if o.VMessSecurity == "" {
			o.VMessSecurity = "auto"
		}
		out["uuid"], out["security"] = string(material), o.VMessSecurity
		if o.AlterID > 0 {
			out["alter_id"] = o.AlterID
		}
	case "trojan", "anytls":
		out["password"] = string(material)
	case "shadowsocks", "shadowtls":
		var password string
		if e.Protocol == "shadowtls" {
			var outerPassword string
			outerPassword, password, ok = strings.Cut(string(material), "\n")
			if !ok {
				return nil
			}
			out["network"] = "tcp"
			outer = map[string]any{
				"type": "shadowtls", "version": 3, "server": e.Host, "server_port": e.Port, "password": outerPassword,
				"tls": map[string]any{"enabled": true, "server_name": strings.ToLower(o.ShadowTLSHandshakeServer)},
			}
		} else {
			password = base64.StdEncoding.EncodeToString(material)
			if e.Transport == "udp" {
				out["network"] = "udp"
			} else if e.Transport == "tcp" && !o.MultiplexEnabled {
				out["network"] = "tcp"
			}
		}
		if strings.HasPrefix(o.Method, "2022-") {
			serverKey, err := proxyidentity.ShadowsocksServerPassword(s.secret, e.ServiceID, o.Method)
			if err != nil {
				return nil
			}
			password = serverKey + ":" + password
		}
		out["type"], out["method"], out["password"] = "shadowsocks", o.Method, password
	case "hysteria":
		out["auth_str"], out["up_mbps"], out["down_mbps"] = string(material), o.UpMbps, o.DownMbps
		if o.Obfs != "" {
			out["obfs"] = o.Obfs
		}
	case "hysteria2":
		out["password"] = string(material)
		if o.Obfs != "" {
			password, err := proxyidentity.Hysteria2ObfsPassword(s.secret, e.ServiceID)
			if err != nil {
				return nil
			}
			out["obfs"] = map[string]any{"type": o.Obfs, "password": password}
		}
	case "tuic", "naive", "mieru":
		user, password, ok := strings.Cut(string(material), "\n")
		if !ok {
			return nil
		}
		out["password"] = password
		if e.Protocol == "tuic" {
			out["uuid"] = user
		} else {
			out["username"] = user
		}
	default:
		return nil
	}
	switch e.Protocol {
	case "tuic":
		if o.CongestionControl != "" {
			out["congestion_control"] = o.CongestionControl
		}
		if o.UDPRelayMode != "" {
			out["udp_relay_mode"] = o.UDPRelayMode
		}
		if o.ZeroRTTHandshake {
			out["zero_rtt_handshake"] = true
		}
		if o.UDPOverStream {
			out["udp_over_stream"] = true
		}
	case "naive":
		if e.LinkTransport == "quic" {
			out["quic"] = true
			if o.CongestionControl != "" {
				out["quic_congestion_control"] = o.CongestionControl
			}
		}
	case "mieru":
		out["transport"] = strings.ToUpper(e.LinkTransport)
		if o.TrafficPattern != "" {
			out["traffic_pattern"] = o.TrafficPattern
		}
		if o.Multiplexing != "" {
			out["multiplexing"] = o.Multiplexing
		}
	}
	out["tag"] = endpointTag(e.ServiceName, index, used)
	if outer != nil {
		outer["tag"] = endpointTag("shadowtls-"+e.ServiceName, index+1, used)
		out["detour"] = outer["tag"]
		// Keep the inner Shadowsocks outbound first so route.final never
		// selects the TLS wrapper directly.
		return []map[string]any{out, outer}
	}
	return []map[string]any{out}
}

func (s *Service) renderConfig(principal string, generation uint64, endpoints []readyEndpoint) ([]byte, error) {
	sort.SliceStable(endpoints, func(i, j int) bool {
		a, b := endpoints[i], endpoints[j]
		if a.ServiceName != b.ServiceName {
			return a.ServiceName < b.ServiceName
		}
		if a.ServiceID != b.ServiceID {
			return a.ServiceID < b.ServiceID
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.ID < b.ID
	})
	outbounds := make([]map[string]any, 0, len(endpoints))
	used := map[string]bool{"mixed-in": true}
	for _, e := range endpoints {
		outbounds = append(outbounds, s.outboundsFor(e, principal, generation, len(outbounds), used)...)
	}
	if len(outbounds) == 0 {
		return nil, ErrNoReadyEndpoints
	}
	config := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080,
		}},
		"outbounds": outbounds,
		"route":     map[string]any{"final": outbounds[0]["tag"], "auto_detect_interface": true},
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
