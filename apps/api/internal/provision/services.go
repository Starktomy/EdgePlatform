package provision

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/subscription"
)

var subscriptionProtocols = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "shadowsocks": true,
	"hysteria": true, "hysteria2": true, "tuic": true, "naive": true,
	"anytls": true, "mieru": true,
}

type ServiceRecord struct {
	ID            string          `json:"id"`
	Name          string          `json:"name"`
	Protocol      string          `json:"protocol"`
	MinReady      uint32          `json:"min_ready"`
	LinkTransport string          `json:"link_transport"`
	SecurityMode  string          `json:"security_mode"`
	FlowKey       string          `json:"flow_key,omitempty"`
	ClientOptions json.RawMessage `json:"client_options"`
}

type CreateServiceInput struct {
	Name          string
	Protocol      string
	MinReady      uint32
	TemplateID    string
	LinkTransport string
	SecurityMode  string
	FlowKey       string
	ClientOptions json.RawMessage
}

type EndpointRecord struct {
	ID                   string `json:"id"`
	ServiceID            string `json:"service_id"`
	Host                 string `json:"host"`
	Port                 uint16 `json:"port"`
	Transport            string `json:"transport"`
	MachineID            string `json:"machine_id"`
	ListenAddress        string `json:"listen_address"`
	ListenPort           uint16 `json:"listen_port"`
	TLSCertificateSHA256 string `json:"tls_certificate_sha256,omitempty"`
	Weight               uint32 `json:"weight"`
	PublishedRevision    string `json:"published_revision,omitempty"`
}

type CreateEndpointInput struct {
	ServiceID            string
	Host                 string
	Port                 uint16
	Transport            string
	MachineID            string
	ListenAddress        string
	ListenPort           uint16
	TLSCertificateSHA256 string
	Weight               uint32
}

type GroupRecord struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Region      string   `json:"region"`
	Revision    string   `json:"revision"`
	EndpointIDs []string `json:"endpoint_ids"`
}

type CreateGroupInput struct {
	Name        string
	Region      string
	EndpointIDs []string
}

type GroupRightRecord struct {
	ID            string    `json:"id"`
	EntitlementID string    `json:"entitlement_id"`
	GroupID       string    `json:"group_id"`
	ValidUntil    time.Time `json:"valid_until"`
}

type GrantRightInput struct {
	GroupID    string
	ValidUntil *time.Time
}

func validServiceShape(protocol, linkTransport, securityMode, flowKey string) bool {
	if !subscriptionProtocols[protocol] || flowKey != "" && flowKey != "xtls-rprx-vision" {
		return false
	}
	switch protocol {
	case "vless":
		if linkTransport != "tcp" && linkTransport != "ws" && linkTransport != "grpc" && linkTransport != "http" && linkTransport != "httpupgrade" {
			return false
		}
		if securityMode == "reality" {
			if linkTransport != "tcp" || flowKey != "" {
				return false
			}
		} else if securityMode == "none" || securityMode == "tls" {
			if flowKey != "" && (flowKey != "xtls-rprx-vision" || linkTransport != "tcp" || securityMode != "tls") {
				return false
			}
		} else {
			return false
		}
		return true
	case "vmess":
		return (linkTransport == "tcp" || linkTransport == "ws" || linkTransport == "grpc" || linkTransport == "http" || linkTransport == "httpupgrade") &&
			(securityMode == "none" || securityMode == "tls") && flowKey == ""
	case "trojan":
		return (linkTransport == "tcp" || linkTransport == "ws" || linkTransport == "grpc" || linkTransport == "http" || linkTransport == "httpupgrade") &&
			securityMode == "tls" && flowKey == ""
	case "shadowsocks", "mieru":
		return (linkTransport == "tcp" || linkTransport == "udp") && securityMode == "native" && flowKey == ""
	case "hysteria", "hysteria2", "tuic":
		return linkTransport == "quic" && securityMode == "tls" && flowKey == ""
	case "naive", "anytls":
		return linkTransport == "tcp" && securityMode == "tls" && flowKey == ""
	default:
		return false
	}
}

func expectedEndpointTransport(protocol, linkTransport string) string {
	switch protocol {
	case "hysteria", "hysteria2", "tuic":
		return "udp"
	case "shadowsocks", "mieru":
		return linkTransport
	default:
		return "tcp"
	}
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

func optionString(values map[string]json.RawMessage, key string) (string, bool, error) {
	raw, ok := values[key]
	if !ok {
		return "", false, nil
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", true, ErrInvalid
	}
	return value, true, nil
}

func optionUint(values map[string]json.RawMessage, key string) (uint64, bool, error) {
	raw, ok := values[key]
	if !ok {
		return 0, false, nil
	}
	var value uint64
	if json.Unmarshal(raw, &value) != nil {
		return 0, true, ErrInvalid
	}
	return value, true, nil
}

func canonicalOptionObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	values := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return nil, ErrInvalid
	}
	return values, nil
}

func setOption(values map[string]json.RawMessage, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return ErrInvalid
	}
	values[key] = raw
	return nil
}

// normalizeClientOptions applies required defaults without deriving
// service-specific Reality material. It is safe to call before idempotency.
func normalizeClientOptions(protocol, linkTransport, securityMode string, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	values, err := canonicalOptionObject(raw)
	if err != nil {
		return nil, err
	}
	if protocol == "shadowsocks" {
		if _, ok := values["method"]; !ok {
			if err := setOption(values, "method", "2022-blake3-aes-128-gcm"); err != nil {
				return nil, err
			}
		}
	}
	if protocol == "vmess" {
		alterID, present, err := optionUint(values, "alter_id")
		if err != nil || present && alterID != 0 {
			return nil, ErrInvalid
		}
	}
	if protocol == "hysteria" {
		up, hasUp, err := optionUint(values, "up_mbps")
		if err != nil || !hasUp || up == 0 || up > 1_000_000 {
			return nil, ErrInvalid
		}
		down, hasDown, err := optionUint(values, "down_mbps")
		if err != nil || !hasDown || down == 0 || down > 1_000_000 {
			return nil, ErrInvalid
		}
	}
	if protocol == "hysteria" {
		if obfs, present, err := optionString(values, "obfs"); err != nil {
			return nil, err
		} else if present && (len(obfs) == 0 || len(obfs) > 64 || !validOptionToken(obfs)) {
			return nil, ErrInvalid
		}
	}
	ws, wsSet, err := optionString(values, "ws_path")
	if err != nil {
		return nil, err
	}
	grpc, grpcSet, err := optionString(values, "grpc_service")
	if err != nil {
		return nil, err
	}
	httpPath, httpSet, err := optionString(values, "http_path")
	if err != nil {
		return nil, err
	}
	transportOK := true
	switch linkTransport {
	case "ws":
		transportOK = wsSet && ws != "" && !grpcSet && !httpSet
	case "grpc":
		transportOK = grpcSet && grpc != "" && !wsSet && !httpSet
	case "http", "httpupgrade":
		transportOK = httpSet && httpPath != "" && !wsSet && !grpcSet
	case "tcp":
		transportOK = !wsSet && !grpcSet && !httpSet
	default:
		transportOK = !wsSet && !grpcSet && !httpSet
	}
	if !transportOK {
		return nil, ErrInvalid
	}
	if securityMode == "reality" {
		serverName, present, err := optionString(values, "server_name")
		if err != nil || !present || !validPublicHost(serverName) {
			return nil, ErrInvalid
		}
		if shortID, provided, err := optionString(values, "reality_short_id"); err != nil {
			return nil, err
		} else if provided {
			rawID, decodeErr := hex.DecodeString(shortID)
			if decodeErr != nil || len(rawID) == 0 || len(rawID) > 16 || strings.ToLower(shortID) != shortID {
				return nil, ErrInvalid
			}
		}
		if publicKey, provided, err := optionString(values, "reality_public_key"); err != nil {
			return nil, err
		} else if provided {
			rawKey, decodeErr := base64.RawURLEncoding.DecodeString(publicKey)
			if decodeErr != nil || len(rawKey) != 32 {
				return nil, ErrInvalid
			}
		}
	}
	canonical, err := json.Marshal(values)
	if err != nil || subscription.ValidateClientOptions(protocol, canonical) != nil {
		return nil, ErrInvalid
	}
	return canonical, nil
}

func validOptionToken(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
			!(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func realityMaterial(secret, serviceID []byte) (privateKey, publicKey, shortID string, err error) {
	if len(secret) < 32 || len(serviceID) != 16 {
		return "", "", "", ErrInvalid
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("edge.subscription.v1:reality-private:"))
	h.Write(serviceID)
	scalar := h.Sum(nil)
	key, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return "", "", "", ErrInvalid
	}
	privateKey = base64.RawURLEncoding.EncodeToString(scalar)
	publicKey = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	h = hmac.New(sha256.New, secret)
	h.Write([]byte("edge.subscription.v1:reality-short:"))
	h.Write(serviceID)
	shortID = hex.EncodeToString(h.Sum(nil)[:8])
	return privateKey, publicKey, shortID, nil
}

func finalizeRealityOptions(secret []byte, serviceID string, values map[string]json.RawMessage) (json.RawMessage, error) {
	rawID, err := decodeID(serviceID)
	if err != nil {
		return nil, err
	}
	_, publicKey, shortID, err := realityMaterial(secret, rawID)
	if err != nil {
		return nil, err
	}
	if provided, ok, err := optionString(values, "reality_public_key"); err != nil {
		return nil, err
	} else if ok && provided != publicKey {
		return nil, ErrInvalid
	}
	if provided, ok, err := optionString(values, "reality_short_id"); err != nil {
		return nil, err
	} else if ok {
		shortID = strings.ToLower(provided)
	}
	if err := setOption(values, "reality_public_key", publicKey); err != nil {
		return nil, err
	}
	if err := setOption(values, "reality_short_id", shortID); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(values)
	if err != nil || subscription.ValidateClientOptions("vless", canonical) != nil {
		return nil, ErrInvalid
	}
	return canonical, nil
}

func (s *Service) CreateService(ctx context.Context, actor, key string, input CreateServiceInput) (ServiceRecord, error) {
	if !validKey(key) || !validID(actor) || !validID(input.TemplateID) || input.MinReady == 0 ||
		!validName(input.Name, 96) || !validServiceShape(input.Protocol, input.LinkTransport, input.SecurityMode, input.FlowKey) {
		return ServiceRecord{}, ErrInvalid
	}
	templateRef, err := decodeID(input.TemplateID)
	if err != nil {
		return ServiceRecord{}, ErrInvalid
	}
	options, err := normalizeClientOptions(input.Protocol, input.LinkTransport, input.SecurityMode, input.ClientOptions)
	if err != nil {
		return ServiceRecord{}, err
	}
	digest, err := digestJSON("proxy.service.create", input.Name, input.Protocol, input.MinReady,
		input.TemplateID, input.LinkTransport, input.SecurityMode, input.FlowKey, json.RawMessage(options))
	if err != nil {
		return ServiceRecord{}, err
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return ServiceRecord{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return ServiceRecord{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return ServiceRecord{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, "proxy.service.create", key, digest); err != nil {
		return ServiceRecord{}, err
	} else if found {
		if len(result) != 16 {
			return ServiceRecord{}, ErrConflict
		}
		return loadServiceTx(ctx, tx, hex.EncodeToString(result))
	}
	serviceID, err := newID()
	if err != nil {
		return ServiceRecord{}, err
	}
	if input.SecurityMode == "reality" {
		values, err := canonicalOptionObject(options)
		if err != nil {
			return ServiceRecord{}, err
		}
		options, err = finalizeRealityOptions(s.secret, serviceID, values)
		if err != nil {
			return ServiceRecord{}, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_services
 (id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key,client_options)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,?,?,?)`,
		serviceID, PlatformScopeID, input.Name, input.Protocol, templateRef, input.MinReady,
		input.LinkTransport, input.SecurityMode, input.FlowKey, options)
	if isDuplicate(err) {
		return ServiceRecord{}, ErrConflict
	}
	if err != nil {
		return ServiceRecord{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, "proxy.service.create", key, digest, mustDecode(serviceID)); err != nil {
		return ServiceRecord{}, err
	}
	if err := recordAudit(ctx, tx, actor, "proxy.service.create", mustDecode(serviceID), digest); err != nil {
		return ServiceRecord{}, err
	}
	record, err := loadServiceTx(ctx, tx, serviceID)
	if err != nil {
		return ServiceRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return ServiceRecord{}, err
	}
	return record, nil
}

func mustDecode(id string) []byte {
	raw, _ := hex.DecodeString(id)
	return raw
}

func loadServiceTx(ctx context.Context, tx *sql.Tx, id string) (ServiceRecord, error) {
	var record ServiceRecord
	var options []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),name,protocol,min_ready,link_transport,security_mode,flow_key,
 COALESCE(CAST(client_options AS CHAR),'{}')
 FROM proxy_services WHERE id=UNHEX(?)`, id).
		Scan(&record.ID, &record.Name, &record.Protocol, &record.MinReady, &record.LinkTransport,
			&record.SecurityMode, &record.FlowKey, &options)
	if errors.Is(err, sql.ErrNoRows) {
		return ServiceRecord{}, ErrNotFound
	}
	if err != nil {
		return ServiceRecord{}, err
	}
	record.ClientOptions = append(json.RawMessage(nil), options...)
	return record, nil
}

func (s *Service) ServicesPage(ctx context.Context, actor, after string, limit int) ([]ServiceRecord, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM proxy_services
 WHERE org_id=UNHEX(?) AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`,
		PlatformScopeID, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]ServiceRecord, 0, len(ids))
	for _, id := range ids {
		item, err := loadServiceTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *Service) CreateEndpoint(ctx context.Context, actor, key string, input CreateEndpointInput) (EndpointRecord, error) {
	if !validKey(key) || !validID(actor) || !validID(input.ServiceID) || !validID(input.MachineID) ||
		!validPublicHost(input.Host) || input.Port == 0 || input.ListenPort < 1024 || input.Weight > 1000 {
		return EndpointRecord{}, ErrInvalid
	}
	if input.Weight == 0 {
		input.Weight = 1
	}
	if input.ListenAddress == "" {
		input.ListenAddress = "127.0.0.1"
	}
	listenAddr, err := netip.ParseAddr(input.ListenAddress)
	if err != nil || !listenAddr.Is4() || listenAddr != netip.MustParseAddr("127.0.0.1") {
		return EndpointRecord{}, ErrInvalid
	}
	machineRaw, err := decodeID(input.MachineID)
	if err != nil {
		return EndpointRecord{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return EndpointRecord{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return EndpointRecord{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return EndpointRecord{}, err
	}
	var protocol, linkTransport, securityMode string
	err = tx.QueryRowContext(ctx, `SELECT protocol,link_transport,security_mode FROM proxy_services
 WHERE id=UNHEX(?) AND org_id=UNHEX(?) FOR UPDATE`, input.ServiceID, PlatformScopeID).
		Scan(&protocol, &linkTransport, &securityMode)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointRecord{}, ErrNotFound
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	expected := expectedEndpointTransport(protocol, linkTransport)
	if input.Transport == "" {
		input.Transport = expected
	}
	if input.Transport != expected {
		return EndpointRecord{}, ErrInvalid
	}
	if (protocol == "vless" || protocol == "vmess") && securityMode == "none" {
		if hostAddr, parseErr := netip.ParseAddr(input.Host); parseErr != nil || !hostAddr.IsLoopback() {
			return EndpointRecord{}, ErrInvalid
		}
	}
	var tlsRef []byte
	if securityMode == "tls" {
		tlsRef, err = decodeHex32(input.TLSCertificateSHA256)
		if err != nil {
			return EndpointRecord{}, ErrInvalid
		}
	} else if input.TLSCertificateSHA256 != "" {
		return EndpointRecord{}, ErrInvalid
	}
	digest, err := digestJSON("proxy.endpoint.create", input.ServiceID, input.Host, input.Port, input.Transport,
		input.MachineID, input.ListenAddress, input.ListenPort, input.TLSCertificateSHA256, input.Weight)
	if err != nil {
		return EndpointRecord{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, "proxy.endpoint.create", key, digest); err != nil {
		return EndpointRecord{}, err
	} else if found {
		if len(result) != 16 {
			return EndpointRecord{}, ErrConflict
		}
		return loadEndpointTx(ctx, tx, hex.EncodeToString(result), input.MachineID)
	}
	var lifecycle string
	var forwardBound int
	err = tx.QueryRowContext(ctx, `SELECT m.lifecycle,
 EXISTS(SELECT 1 FROM forward_control f WHERE f.machine_id=m.id)
 FROM machines m WHERE m.id=? FOR UPDATE`, machineRaw).Scan(&lifecycle, &forwardBound)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointRecord{}, ErrNotFound
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	if lifecycle != "enrolled" && lifecycle != "online" && lifecycle != "unknown" {
		return EndpointRecord{}, ruleError("machine_unavailable", "节点未注册或已撤销，不能放置代理入口", ErrConflict)
	}
	if forwardBound != 0 {
		return EndpointRecord{}, ruleError("machine_forward_bound", "节点已绑定正向代理，不能同时接收订阅数据面", ErrConflict)
	}
	var occupied int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_endpoint_placements
 WHERE machine_id=? AND listen_port=? FOR UPDATE`, machineRaw, input.ListenPort).Scan(&occupied)
	if err != nil {
		return EndpointRecord{}, err
	}
	if occupied != 0 {
		return EndpointRecord{}, ErrConflict
	}
	endpointID, err := newID()
	if err != nil {
		return EndpointRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_endpoints
 (id,service_id,host,port,transport,tls_ref,catalog_revision,published_revision)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,1,NULL)`,
		endpointID, input.ServiceID, input.Host, input.Port, input.Transport, tlsRef)
	if isDuplicate(err) {
		return EndpointRecord{}, ErrConflict
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_endpoint_placements
 (endpoint_id,machine_id,listen_ip,listen_port,tls_certificate_sha256,weight,enabled,created_at,updated_at)
 VALUES(UNHEX(?),?,?,?,?,?,TRUE,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`,
		endpointID, machineRaw, listenAddr.AsSlice(), input.ListenPort, tlsRef, input.Weight)
	if isDuplicate(err) {
		return EndpointRecord{}, ErrConflict
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	allowed := []string{"vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "naive", "anytls", "mieru"}
	allowedJSON, _ := json.Marshal(allowed)
	_, err = tx.ExecContext(ctx, `INSERT IGNORE INTO proxy_realms(id,name,allowed_protocols,revision)
 VALUES(UNHEX(?),?,?,1)`, SubscriptionRealmID, subscriptionRealmName, allowedJSON)
	if err != nil {
		return EndpointRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO endpoint_realms(id,endpoint_id,realm_id)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?))`, mustNewID(), endpointID, SubscriptionRealmID)
	if isDuplicate(err) {
		return EndpointRecord{}, ErrConflict
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, "proxy.endpoint.create", key, digest, mustDecode(endpointID)); err != nil {
		return EndpointRecord{}, err
	}
	if err := recordAudit(ctx, tx, actor, "proxy.endpoint.create", mustDecode(endpointID), digest); err != nil {
		return EndpointRecord{}, err
	}
	record, err := loadEndpointTx(ctx, tx, endpointID, input.MachineID)
	if err != nil {
		return EndpointRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return EndpointRecord{}, err
	}
	return record, nil
}

func loadEndpointTx(ctx context.Context, tx *sql.Tx, endpointID, machineID string) (EndpointRecord, error) {
	var record EndpointRecord
	var listenIP []byte
	var cert []byte
	var published sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(e.id)),LOWER(HEX(e.service_id)),e.host,e.port,e.transport,
 LOWER(HEX(p.machine_id)),p.listen_ip,p.listen_port,p.tls_certificate_sha256,p.weight,e.published_revision
 FROM proxy_endpoints e JOIN proxy_endpoint_placements p ON p.endpoint_id=e.id
 WHERE e.id=UNHEX(?) AND p.machine_id=UNHEX(?)`, endpointID, machineID).
		Scan(&record.ID, &record.ServiceID, &record.Host, &record.Port, &record.Transport,
			&record.MachineID, &listenIP, &record.ListenPort, &cert, &record.Weight, &published)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointRecord{}, ErrNotFound
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	addr, ok := netip.AddrFromSlice(listenIP)
	if !ok {
		return EndpointRecord{}, ErrNotFound
	}
	record.ListenAddress = addr.String()
	if len(cert) == 32 {
		record.TLSCertificateSHA256 = hex.EncodeToString(cert)
	}
	if published.Valid && published.Int64 > 0 {
		record.PublishedRevision = strconv.FormatInt(published.Int64, 10)
	}
	return record, nil
}

func (s *Service) EndpointsPage(ctx context.Context, actor, after string, limit int) ([]EndpointRecord, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.id)),LOWER(HEX(p.machine_id))
 FROM proxy_endpoints e JOIN proxy_endpoint_placements p ON p.endpoint_id=e.id
 WHERE (?='' OR e.id>UNHEX(?)) ORDER BY e.id,p.machine_id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	type pair struct{ endpoint, machine string }
	var pairs []pair
	for rows.Next() {
		var item pair
		if err := rows.Scan(&item.endpoint, &item.machine); err != nil {
			rows.Close()
			return nil, err
		}
		pairs = append(pairs, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]EndpointRecord, 0, len(pairs))
	for _, item := range pairs {
		record, err := loadEndpointTx(ctx, tx, item.endpoint, item.machine)
		if err != nil {
			return nil, err
		}
		items = append(items, record)
	}
	return items, nil
}

func (s *Service) CreateGroup(ctx context.Context, actor, key string, input CreateGroupInput) (GroupRecord, error) {
	if !validKey(key) || !validID(actor) || !validName(input.Name, 96) || !validName(input.Region, 96) ||
		len(input.EndpointIDs) == 0 || len(input.EndpointIDs) > 128 {
		return GroupRecord{}, ErrInvalid
	}
	seen := map[string]bool{}
	endpoints := make([]string, 0, len(input.EndpointIDs))
	for _, id := range input.EndpointIDs {
		if !validID(id) || seen[id] {
			return GroupRecord{}, ErrInvalid
		}
		seen[id] = true
		endpoints = append(endpoints, id)
	}
	sort.Strings(endpoints)
	digest, err := digestJSON("proxy.group.create", input.Name, input.Region, endpoints)
	if err != nil {
		return GroupRecord{}, err
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return GroupRecord{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return GroupRecord{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return GroupRecord{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, "proxy.group.create", key, digest); err != nil {
		return GroupRecord{}, err
	} else if found {
		if len(result) != 16 {
			return GroupRecord{}, ErrConflict
		}
		return loadGroupTx(ctx, tx, hex.EncodeToString(result))
	}
	for _, endpointID := range endpoints {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM proxy_endpoints WHERE id=UNHEX(?) FOR UPDATE`, endpointID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return GroupRecord{}, ErrNotFound
		}
		if err != nil {
			return GroupRecord{}, err
		}
	}
	groupID, err := newID()
	if err != nil {
		return GroupRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_groups(id,name,revision,region)
 VALUES(UNHEX(?),?,1,?)`, groupID, input.Name, input.Region)
	if isDuplicate(err) {
		return GroupRecord{}, ErrConflict
	}
	if err != nil {
		return GroupRecord{}, err
	}
	for _, endpointID := range endpoints {
		_, err = tx.ExecContext(ctx, `INSERT INTO proxy_group_members(id,group_id,endpoint_id)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?))`, mustNewID(), groupID, endpointID)
		if err != nil {
			return GroupRecord{}, err
		}
	}
	if err := saveIdempotency(ctx, tx, actor, "proxy.group.create", key, digest, mustDecode(groupID)); err != nil {
		return GroupRecord{}, err
	}
	if err := recordAudit(ctx, tx, actor, "proxy.group.create", mustDecode(groupID), digest); err != nil {
		return GroupRecord{}, err
	}
	record, err := loadGroupTx(ctx, tx, groupID)
	if err != nil {
		return GroupRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return GroupRecord{}, err
	}
	return record, nil
}

func loadGroupTx(ctx context.Context, tx *sql.Tx, groupID string) (GroupRecord, error) {
	var record GroupRecord
	var revision uint64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),name,region,revision
 FROM proxy_groups WHERE id=UNHEX(?)`, groupID).Scan(&record.ID, &record.Name, &record.Region, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return GroupRecord{}, ErrNotFound
	}
	if err != nil {
		return GroupRecord{}, err
	}
	record.Revision = strconv.FormatUint(revision, 10)
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(endpoint_id)) FROM proxy_group_members
 WHERE group_id=UNHEX(?) ORDER BY endpoint_id`, groupID)
	if err != nil {
		return GroupRecord{}, err
	}
	defer rows.Close()
	record.EndpointIDs = make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return GroupRecord{}, err
		}
		record.EndpointIDs = append(record.EndpointIDs, id)
	}
	return record, rows.Err()
}

func (s *Service) GroupsPage(ctx context.Context, actor, after string, limit int) ([]GroupRecord, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM proxy_groups
 WHERE (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]GroupRecord, 0, len(ids))
	for _, id := range ids {
		item, err := loadGroupTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *Service) GrantRight(ctx context.Context, actor, entitlementID, key string, input GrantRightInput) (GroupRightRecord, error) {
	if !validKey(key) || !validID(actor) || !validID(entitlementID) || !validID(input.GroupID) {
		return GroupRightRecord{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return GroupRightRecord{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return GroupRightRecord{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return GroupRightRecord{}, err
	}
	var contractUntilMs int64
	err = tx.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',c.valid_until) DIV 1000
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND e.kind='subscription' AND e.state='active'
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) FOR UPDATE`, entitlementID).Scan(&contractUntilMs)
	if errors.Is(err, sql.ErrNoRows) {
		return GroupRightRecord{}, ruleError("entitlement_unavailable", "订阅权益不存在或未生效", ErrNotFound)
	}
	if err != nil {
		return GroupRightRecord{}, err
	}
	var groupRevision uint64
	var groupMembers int
	err = tx.QueryRowContext(ctx, `SELECT g.revision,(SELECT COUNT(*) FROM proxy_group_members gm WHERE gm.group_id=g.id)
 FROM proxy_groups g WHERE g.id=UNHEX(?) FOR UPDATE`, input.GroupID).Scan(&groupRevision, &groupMembers)
	if errors.Is(err, sql.ErrNoRows) {
		return GroupRightRecord{}, ErrNotFound
	}
	if err != nil {
		return GroupRightRecord{}, err
	}
	if groupMembers == 0 {
		return GroupRightRecord{}, ruleError("group_empty", "线路组没有可用入口", ErrConflict)
	}
	nowMs := time.Now().UnixMilli()
	untilMs := contractUntilMs
	if input.ValidUntil != nil {
		untilMs = input.ValidUntil.UnixMilli()
		if untilMs <= nowMs || untilMs > contractUntilMs {
			return GroupRightRecord{}, ErrInvalid
		}
	}
	digest, err := digestJSON("proxy.entitlement.grant", entitlementID, input.GroupID, untilMs)
	if err != nil {
		return GroupRightRecord{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, "proxy.entitlement.grant", key, digest); err != nil {
		return GroupRightRecord{}, err
	} else if found {
		if len(result) != 16 {
			return GroupRightRecord{}, ErrConflict
		}
		return loadGroupRightTx(ctx, tx, hex.EncodeToString(result))
	}
	// The entitlement lock serializes replacement with grants and revocations.
	// An expired row must not block a fresh term for this group.
	if _, err = tx.ExecContext(ctx, `DELETE FROM proxy_group_rights
 WHERE entitlement_id=UNHEX(?) AND group_id=UNHEX(?) AND valid_until<=UTC_TIMESTAMP(6)`, entitlementID, input.GroupID); err != nil {
		return GroupRightRecord{}, err
	}
	rightID, err := newID()
	if err != nil {
		return GroupRightRecord{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_group_rights(id,entitlement_id,group_id,valid_until)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?)`, rightID, entitlementID, input.GroupID, time.UnixMilli(untilMs).UTC())
	if isDuplicate(err) {
		return GroupRightRecord{}, ErrConflict
	}
	if err != nil {
		return GroupRightRecord{}, err
	}
	if err := changeGroupAccess(ctx, tx, entitlementID, input.GroupID); err != nil {
		return GroupRightRecord{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, "proxy.entitlement.grant", key, digest, mustDecode(rightID)); err != nil {
		return GroupRightRecord{}, err
	}
	if err := recordAudit(ctx, tx, actor, "proxy.entitlement.grant", mustDecode(rightID), digest); err != nil {
		return GroupRightRecord{}, err
	}
	record, err := loadGroupRightTx(ctx, tx, rightID)
	if err != nil {
		return GroupRightRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return GroupRightRecord{}, err
	}
	return record, nil
}

func invalidateGroupMachinesTx(ctx context.Context, tx *sql.Tx, groupID string) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sc.machine_id
 FROM singbox_controls sc
 JOIN proxy_endpoint_placements pl ON pl.machine_id=sc.machine_id AND pl.enabled=TRUE
 JOIN proxy_group_members gm ON gm.endpoint_id=pl.endpoint_id
 WHERE gm.group_id=UNHEX(?) ORDER BY sc.machine_id FOR UPDATE`, groupID)
	if err != nil {
		return err
	}
	var machines [][]byte
	for rows.Next() {
		var machine []byte
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return err
		}
		machines = append(machines, append([]byte(nil), machine...))
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, machine := range machines {
		if err := invalidateSubscriptionMachine(ctx, tx, machine); err != nil {
			return err
		}
	}
	return nil
}

func invalidateSubscriptionMachine(ctx context.Context, tx *sql.Tx, machine []byte) error {
	var revision uint64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, machine).Scan(&revision); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if revision == ^uint64(0) {
		return ErrConflict
	}
	revision++
	if _, err := tx.ExecContext(ctx, `UPDATE singbox_controls SET revision=?,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=?`, revision, machine); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE assignments
 SET desired_rev=?,state=IF(active_rev=0,'preparing',IF(state='failed','preparing','degraded'))
 WHERE id=? AND machine_id=? AND module=4 AND retired_at IS NULL`, revision, machine, machine); err != nil {
		return err
	}
	return nil
}

func loadGroupRightTx(ctx context.Context, tx *sql.Tx, rightID string) (GroupRightRecord, error) {
	var record GroupRightRecord
	var untilMs int64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(entitlement_id)),LOWER(HEX(group_id)),
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',valid_until) DIV 1000
 FROM proxy_group_rights WHERE id=UNHEX(?)`, rightID).
		Scan(&record.ID, &record.EntitlementID, &record.GroupID, &untilMs)
	if errors.Is(err, sql.ErrNoRows) {
		return GroupRightRecord{}, ErrNotFound
	}
	if err != nil {
		return GroupRightRecord{}, err
	}
	record.ValidUntil = time.UnixMilli(untilMs).UTC()
	return record, nil
}
