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

type clientOptions struct {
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
	AlterID           *int
	UpMbps            *int
	DownMbps          *int
}

var shadowsocksMethods = map[string]int{
	"2022-blake3-aes-128-gcm": 16,
	"2022-blake3-aes-256-gcm": 32,
	"aes-128-gcm":             16,
	"aes-256-gcm":             32,
	"chacha20-ietf-poly1305":  32,
}

var vmessSecurityModes = map[string]bool{
	"auto": true, "aes-128-gcm": true, "chacha20-poly1305": true, "none": true, "zero": true,
}

// Group once per principal and service. A healthy node counts only if its
// active snapshot actually contains this credential, endpoint and live grant.
func readyByPrincipal(ctx context.Context, tx *sql.Tx, principals []string) (map[string][]readyEndpoint, error) {
	out := make(map[string][]readyEndpoint, len(principals))
	if len(principals) == 0 {
		return out, nil
	}
	args := []any{SubscriptionRealmID}
	for _, id := range principals {
		args = append(args, id)
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT LOWER(HEX(p.id)),m.id,s.min_ready,
 LOWER(HEX(e.id)),e.host,e.port,e.transport,LOWER(HEX(s.id)),s.name,s.protocol,s.link_transport,s.security_mode,s.flow_key,
 COALESCE(CAST(s.client_options AS CHAR),'{}')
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
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest
 AND mc.auth_epoch=m.auth_epoch AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)
 WHERE p.kind='subscription' AND p.realm_id=UNHEX(?) AND p.id IN (`+strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(principals)), ",")+`)
 AND e.published_revision IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM access_revocations ar WHERE ar.credential_id=v.credential_id AND ar.through_generation>=v.generation)
 AND (s.security_mode<>'none' OR (LENGTH(INET6_ATON(e.host))=4 AND LEFT(INET6_ATON(e.host),1)=X'7F')
 OR INET6_ATON(e.host)=INET6_ATON('::1'))
 ORDER BY p.id,s.name,s.id,e.host,e.port,e.transport,e.id`, args...)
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
		var principal, machine string
		var item readyEndpoint
		var required int
		if err := rows.Scan(&principal, &machine, &required, &item.ID, &item.Host, &item.Port, &item.Transport,
			&item.ServiceID, &item.ServiceName, &item.Protocol, &item.LinkTransport, &item.SecurityMode, &item.FlowKey, &item.ClientOptions); err != nil {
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

func validOptionString(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit && utf8.ValidString(value) && strings.TrimSpace(value) == value &&
		!strings.ContainsAny(value, "\r\n\x00") && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validPath(value string) bool {
	return validOptionString(value, 256) && strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "?#\t\r\n\\")
}

func validRealityKey(value string) bool {
	if !validOptionString(value, 128) {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
			c != '+' && c != '/' && c != '=' && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func validHex(value string, limit int) bool {
	if len(value) > limit || len(value)%2 != 0 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func allowedOptions(protocol string) map[string]bool {
	switch protocol {
	case "vless":
		return map[string]bool{"server_name": true, "ws_path": true, "grpc_service": true,
			"http_path": true, "reality_public_key": true, "reality_short_id": true}
	case "vmess":
		return map[string]bool{"server_name": true, "ws_path": true, "grpc_service": true,
			"http_path": true, "security": true, "alter_id": true}
	case "trojan":
		return map[string]bool{"server_name": true, "ws_path": true, "grpc_service": true, "http_path": true}
	case "shadowsocks":
		return map[string]bool{"method": true}
	case "hysteria":
		return map[string]bool{"server_name": true, "up_mbps": true, "down_mbps": true, "obfs": true}
	case "hysteria2":
		return map[string]bool{"server_name": true}
	case "tuic":
		return map[string]bool{"server_name": true, "congestion_control": true, "udp_relay_mode": true}
	case "naive", "anytls":
		return map[string]bool{"server_name": true}
	case "mieru":
		return map[string]bool{"traffic_pattern": true, "multiplexing": true}
	default:
		return nil
	}
}

// ValidateClientOptions checks public client options with the exact rules used
// when subscription configs are rendered. Callers persist only canonical JSON.
func ValidateClientOptions(protocol string, raw []byte) error {
	_, ok := parseClientOptions(protocol, string(raw))
	if !ok {
		return ErrInvalid
	}
	return nil
}

func parseClientOptions(protocol, raw string) (clientOptions, bool) {
	var out clientOptions
	if raw == "" {
		return out, true
	}
	var values map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &values) != nil || values == nil {
		return out, false
	}
	allowed := allowedOptions(protocol)
	if allowed == nil {
		return out, false
	}
	for key := range values {
		if !allowed[key] {
			return out, false
		}
	}
	stringValue := func(key string, limit int) (string, bool) {
		raw, ok := values[key]
		if !ok {
			return "", true
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || !validOptionString(value, limit) {
			return "", false
		}
		return value, true
	}
	integerValue := func(key string) (*int, bool) {
		raw, ok := values[key]
		if !ok {
			return nil, true
		}
		var value int
		if json.Unmarshal(raw, &value) != nil || value < 0 {
			return nil, false
		}
		return &value, true
	}
	var ok bool
	for key, target := range map[string]*string{
		"server_name": &out.ServerName, "ws_path": &out.WSPath, "grpc_service": &out.GRPCService,
		"http_path": &out.HTTPPath, "method": &out.Method, "security": &out.VMessSecurity,
		"obfs": &out.Obfs, "congestion_control": &out.CongestionControl,
		"udp_relay_mode": &out.UDPRelayMode, "traffic_pattern": &out.TrafficPattern,
		"multiplexing": &out.Multiplexing, "reality_public_key": &out.RealityPublicKey,
		"reality_short_id": &out.RealityShortID,
	} {
		if !allowed[key] {
			continue
		}
		*target, ok = stringValue(key, 256)
		if !ok {
			return out, false
		}
	}
	if out.ServerName != "" && !validPublicHost(out.ServerName) ||
		out.WSPath != "" && !validPath(out.WSPath) ||
		out.HTTPPath != "" && !validPath(out.HTTPPath) ||
		out.GRPCService != "" && !validServiceName(out.GRPCService) ||
		out.RealityPublicKey != "" && !validRealityKey(out.RealityPublicKey) ||
		out.RealityShortID != "" && !validHex(out.RealityShortID, 32) {
		return out, false
	}
	if out.VMessSecurity != "" && !vmessSecurityModes[out.VMessSecurity] ||
		out.Method != "" && shadowsocksMethods[out.Method] == 0 ||
		out.CongestionControl != "" && !map[string]bool{"cubic": true, "new_reno": true, "bbr": true}[out.CongestionControl] ||
		out.UDPRelayMode != "" && !map[string]bool{"native": true, "quic": true}[out.UDPRelayMode] {
		return out, false
	}
	if out.AlterID, ok = integerValue("alter_id"); !ok {
		return out, false
	}
	if out.UpMbps, ok = integerValue("up_mbps"); !ok {
		return out, false
	}
	if out.DownMbps, ok = integerValue("down_mbps"); !ok {
		return out, false
	}
	return out, true
}

func validServiceName(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
			c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func deriveMaterial(secret []byte, purpose, principal, credential string, generation uint64) []byte {
	return proxyidentity.Derive(secret, purpose, principal, credential, generation)
}

func encodedIdentity(secret []byte, purpose, principal string, generation uint64, size int, rawURL bool) string {
	if rawURL {
		value, _ := proxyidentity.Password(secret, purpose, principal, principal, generation, size)
		return value
	}
	raw := proxyidentity.Derive(secret, purpose, principal, principal, generation)[:size]
	return base64.StdEncoding.EncodeToString(raw)
}

func uuidIdentity(secret []byte, purpose, principal string, generation uint64) string {
	value, _ := proxyidentity.UUID(secret, purpose, principal, principal, generation)
	return value
}

func shadowsocksPassword(secret []byte, principal string, generation uint64, method string) string {
	value, _ := proxyidentity.ShadowsocksPassword(secret, principal, principal, generation, method)
	return value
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

func transportFor(endpoint readyEndpoint, options clientOptions) (map[string]any, bool) {
	if endpoint.Transport != "tcp" {
		return nil, false
	}
	switch endpoint.LinkTransport {
	case "tcp":
		if options.WSPath != "" || options.GRPCService != "" || options.HTTPPath != "" {
			return nil, false
		}
		return nil, true
	case "ws":
		if options.WSPath == "" || options.GRPCService != "" || options.HTTPPath != "" {
			return nil, false
		}
		return map[string]any{"type": "ws", "path": options.WSPath}, true
	case "grpc":
		if options.GRPCService == "" || options.WSPath != "" || options.HTTPPath != "" {
			return nil, false
		}
		return map[string]any{"type": "grpc", "service_name": options.GRPCService}, true
	case "http":
		if options.HTTPPath == "" || options.WSPath != "" || options.GRPCService != "" {
			return nil, false
		}
		return map[string]any{"type": "http", "path": options.HTTPPath}, true
	case "httpupgrade":
		if options.HTTPPath == "" || options.WSPath != "" || options.GRPCService != "" {
			return nil, false
		}
		return map[string]any{"type": "httpupgrade", "path": options.HTTPPath}, true
	default:
		return nil, false
	}
}

func tlsFor(endpoint readyEndpoint, options clientOptions, protocol string) (map[string]any, bool) {
	switch endpoint.SecurityMode {
	case "none":
		if options.ServerName != "" || options.RealityPublicKey != "" || options.RealityShortID != "" {
			return nil, false
		}
		return nil, true
	case "tls":
		serverName := options.ServerName
		if serverName == "" {
			serverName = endpoint.Host
		}
		if !validPublicHost(serverName) || options.RealityPublicKey != "" || options.RealityShortID != "" {
			return nil, false
		}
		return map[string]any{"enabled": true, "server_name": serverName}, true
	case "reality":
		if protocol != "vless" || endpoint.LinkTransport != "tcp" ||
			options.RealityPublicKey == "" || options.RealityShortID == "" || options.WSPath != "" ||
			options.GRPCService != "" || options.HTTPPath != "" {
			return nil, false
		}
		serverName := options.ServerName
		if serverName == "" {
			serverName = endpoint.Host
		}
		if !validPublicHost(serverName) {
			return nil, false
		}
		return map[string]any{
			"enabled": true, "server_name": serverName,
			"utls": map[string]any{"enabled": true, "fingerprint": "chrome"},
			"reality": map[string]any{"enabled": true, "public_key": options.RealityPublicKey,
				"short_id": options.RealityShortID},
		}, true
	default:
		return nil, false
	}
}

func validCoreEndpoint(endpoint readyEndpoint) bool {
	return endpoint.Port != 0 && ValidEndpointHost(endpoint.Host, endpoint.SecurityMode)
}

func appendVLESS(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "vless" || !validCoreEndpoint(endpoint) {
		return outbounds, false
	}
	if endpoint.FlowKey != "" && (endpoint.FlowKey != "xtls-rprx-vision" || endpoint.SecurityMode != "tls") {
		return outbounds, false
	}
	transport, ok := transportFor(endpoint, options)
	if !ok {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "vless")
	if !ok {
		return outbounds, false
	}
	outbound := map[string]any{
		"type": "vless", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"uuid": uuidIdentity(secret, "vless", principal, generation),
	}
	if endpoint.FlowKey != "" {
		outbound["flow"] = endpoint.FlowKey
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	if tls != nil {
		outbound["tls"] = tls
	}
	return append(outbounds, outbound), true
}

func appendVMess(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "vmess" || !validCoreEndpoint(endpoint) || endpoint.FlowKey != "" {
		return outbounds, false
	}
	transport, ok := transportFor(endpoint, options)
	if !ok {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "vmess")
	if !ok {
		return outbounds, false
	}
	security := options.VMessSecurity
	if security == "" {
		security = "auto"
	}
	outbound := map[string]any{
		"type": "vmess", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"uuid": uuidIdentity(secret, "vmess", principal, generation), "security": security,
	}
	if options.AlterID != nil && *options.AlterID > 0 {
		outbound["alter_id"] = *options.AlterID
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	if tls != nil {
		outbound["tls"] = tls
	}
	return append(outbounds, outbound), true
}

func appendTrojan(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "trojan" || !validCoreEndpoint(endpoint) || endpoint.FlowKey != "" ||
		endpoint.SecurityMode != "tls" {
		return outbounds, false
	}
	transport, ok := transportFor(endpoint, options)
	if !ok {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "trojan")
	if !ok {
		return outbounds, false
	}
	outbound := map[string]any{
		"type": "trojan", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"password": encodedIdentity(secret, "trojan", principal, generation, 32, true),
		"tls":      tls,
	}
	if transport != nil {
		outbound["transport"] = transport
	}
	return append(outbounds, outbound), true
}

func appendShadowsocks(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "shadowsocks" || !validCoreEndpoint(endpoint) ||
		(endpoint.Transport != "tcp" && endpoint.Transport != "udp") ||
		endpoint.LinkTransport != endpoint.Transport || endpoint.SecurityMode != "native" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	method := options.Method
	if method == "" {
		method = "2022-blake3-aes-128-gcm"
	}
	if shadowsocksMethods[method] == 0 {
		return outbounds, false
	}
	outbound := map[string]any{
		"type": "shadowsocks", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"method": method, "password": shadowsocksPassword(secret, principal, generation, method),
	}
	if strings.HasPrefix(method, "2022-") {
		serverKey, err := proxyidentity.ShadowsocksServerPassword(secret, endpoint.ServiceID, method)
		if err != nil {
			return outbounds, false
		}
		outbound["password"] = serverKey + ":" + shadowsocksPassword(secret, principal, generation, method)
	}
	if endpoint.Transport == "udp" {
		outbound["network"] = "udp"
	}
	return append(outbounds, outbound), true
}

func appendHysteria(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "hysteria" || !validCoreEndpoint(endpoint) || endpoint.Transport != "udp" ||
		endpoint.LinkTransport != "quic" || endpoint.SecurityMode != "tls" || endpoint.FlowKey != "" ||
		options.UpMbps == nil || options.DownMbps == nil || *options.UpMbps <= 0 || *options.DownMbps <= 0 {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "hysteria")
	if !ok {
		return outbounds, false
	}
	outbound := map[string]any{
		"type": "hysteria", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"up_mbps": *options.UpMbps, "down_mbps": *options.DownMbps,
		"auth_str": encodedIdentity(secret, "hysteria-auth", principal, generation, 32, true),
		"tls":      tls,
	}
	if options.Obfs != "" {
		outbound["obfs"] = options.Obfs
	}
	return append(outbounds, outbound), true
}

func appendHysteria2(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "hysteria2" || !validCoreEndpoint(endpoint) || endpoint.Transport != "udp" ||
		endpoint.LinkTransport != "quic" || endpoint.SecurityMode != "tls" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "hysteria2")
	if !ok {
		return outbounds, false
	}
	tls["alpn"] = []string{"h3"}
	outbound := map[string]any{
		"type": "hysteria2", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"password": encodedIdentity(secret, "hysteria2", principal, generation, 32, true),
		"tls":      tls,
	}
	return append(outbounds, outbound), true
}

func appendTUIC(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "tuic" || !validCoreEndpoint(endpoint) || endpoint.Transport != "udp" ||
		endpoint.LinkTransport != "quic" || endpoint.SecurityMode != "tls" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "tuic")
	if !ok {
		return outbounds, false
	}
	tls["alpn"] = []string{"h3"}
	outbound := map[string]any{
		"type": "tuic", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"uuid":     uuidIdentity(secret, "tuic", principal, generation),
		"password": encodedIdentity(secret, "tuic-password", principal, generation, 32, true),
		"tls":      tls,
	}
	if options.CongestionControl != "" {
		outbound["congestion_control"] = options.CongestionControl
	}
	if options.UDPRelayMode != "" {
		outbound["udp_relay_mode"] = options.UDPRelayMode
	}
	return append(outbounds, outbound), true
}

func appendNaive(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "naive" || !validCoreEndpoint(endpoint) || endpoint.Transport != "tcp" ||
		endpoint.LinkTransport != "tcp" || endpoint.SecurityMode != "tls" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "naive")
	if !ok {
		return outbounds, false
	}
	user := "u" + hex.EncodeToString(deriveMaterial(secret, "naive-user", principal, principal, generation)[:8])
	outbound := map[string]any{
		"type": "naive", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port, "username": user,
		"password": encodedIdentity(secret, "naive-password", principal, generation, 32, true),
		"tls":      tls,
	}
	return append(outbounds, outbound), true
}

func appendAnyTLS(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "anytls" || !validCoreEndpoint(endpoint) || endpoint.Transport != "tcp" ||
		endpoint.LinkTransport != "tcp" || endpoint.SecurityMode != "tls" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	tls, ok := tlsFor(endpoint, options, "anytls")
	if !ok {
		return outbounds, false
	}
	outbound := map[string]any{
		"type": "anytls", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"password": encodedIdentity(secret, "anytls", principal, generation, 32, true),
		"tls":      tls,
	}
	return append(outbounds, outbound), true
}

func appendMieru(secret []byte, outbounds []any, used map[string]bool, endpoint readyEndpoint,
	options clientOptions, principal string, generation uint64) ([]any, bool) {
	if endpoint.Protocol != "mieru" || !validCoreEndpoint(endpoint) ||
		endpoint.Transport != endpoint.LinkTransport ||
		(endpoint.Transport != "tcp" && endpoint.Transport != "udp") ||
		endpoint.SecurityMode != "native" || endpoint.FlowKey != "" {
		return outbounds, false
	}
	user := "u" + hex.EncodeToString(deriveMaterial(secret, "mieru-user", principal, principal, generation)[:8])
	outbound := map[string]any{
		"type": "mieru", "tag": endpointTag(endpoint.ServiceName, len(outbounds), used),
		"server": endpoint.Host, "server_port": endpoint.Port,
		"transport": strings.ToUpper(endpoint.LinkTransport), "username": user,
		"password": encodedIdentity(secret, "mieru-password", principal, generation, 32, true),
	}
	if options.TrafficPattern != "" {
		outbound["traffic_pattern"] = options.TrafficPattern
	}
	if options.Multiplexing != "" {
		outbound["multiplexing"] = options.Multiplexing
	}
	return append(outbounds, outbound), true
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
	outbounds := make([]any, 0, len(endpoints))
	used := make(map[string]bool)
	for _, endpoint := range endpoints {
		options, ok := parseClientOptions(endpoint.Protocol, endpoint.ClientOptions.String)
		if !ok {
			continue
		}
		switch endpoint.Protocol {
		case "vless":
			outbounds, _ = appendVLESS(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "vmess":
			outbounds, _ = appendVMess(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "trojan":
			outbounds, _ = appendTrojan(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "shadowsocks":
			outbounds, _ = appendShadowsocks(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "hysteria":
			outbounds, _ = appendHysteria(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "hysteria2":
			outbounds, _ = appendHysteria2(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "tuic":
			outbounds, _ = appendTUIC(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "naive":
			outbounds, _ = appendNaive(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "anytls":
			outbounds, _ = appendAnyTLS(s.secret, outbounds, used, endpoint, options, principal, generation)
		case "mieru":
			outbounds, _ = appendMieru(s.secret, outbounds, used, endpoint, options, principal, generation)
		}
	}
	if len(outbounds) == 0 {
		return nil, ErrNoReadyEndpoints
	}
	first, _ := outbounds[0].(map[string]any)
	firstTag, _ := first["tag"].(string)
	config := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080,
		}},
		"outbounds": outbounds,
		"route":     map[string]any{"final": firstTag, "auto_detect_interface": true},
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
