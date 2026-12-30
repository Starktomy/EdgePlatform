package cdn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/contracts/netpolicy"
	"github.com/miekg/dns"
	"golang.org/x/crypto/chacha20poly1305"
)

const maxDNSValues = 8
const dnsCredentialCapacity = 512 // dns_connections.credential_ref

type DNSConnectionInput struct {
	Zone        string          `json:"zone"`
	Provider    string          `json:"provider"`
	Credentials json.RawMessage `json:"credentials"`
}

type DNSConnection struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Zone      string `json:"zone"`
	Provider  string `json:"provider"`
	State     string `json:"state"`
}

type DNSRecordInput struct {
	ClaimID string   `json:"claim_id"`
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Values  []string `json:"values"`
	TTL     uint32   `json:"ttl"`
}

type DNSChange struct {
	ID           string   `json:"id"`
	ConnectionID string   `json:"connection_id"`
	ClaimID      string   `json:"claim_id"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Before       []string `json:"before"`
	After        []string `json:"after"`
	State        string   `json:"state"`
}

type dnsCredentials struct {
	Token     string `json:"token,omitempty"`
	Server    string `json:"server,omitempty"`
	KeyName   string `json:"key_name,omitempty"`
	KeySecret string `json:"key_secret,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
}

type storedDNSRecord struct {
	Name string
	Type string
	TTL  uint32
	Data []string
}

type dnsProvider interface {
	Lookup(context.Context, string) ([]storedDNSRecord, error)
	Replace(context.Context, string, string, []string, uint32) error
	ChallengeTXT(context.Context, string, string, uint32, bool) error
}

func normalizeZone(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if _, err := normalizeHostname(value, true); err != nil {
		return "", ErrInvalid
	}
	return value, nil
}

func dnsKey(secret []byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte("edge-cdn-dns-credentials-v1\x00"))
	hash.Write(secret)
	var key [32]byte
	copy(key[:], hash.Sum(nil))
	return key
}

func (s *Service) sealDNS(connection []byte, credentials dnsCredentials) ([]byte, error) {
	if len(s.secret) < 32 || len(connection) != 16 {
		return nil, ruleError("service_key_unavailable", "DNS 凭据加密密钥未配置", ErrConflict)
	}
	key := dnsKey(s.secret)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := json.Marshal(credentials)
	if err != nil || len(plain)+1+aead.NonceSize()+aead.Overhead() > dnsCredentialCapacity {
		return nil, ErrInvalid
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 1+len(nonce))
	out[0] = 1
	copy(out[1:], nonce)
	return aead.Seal(out, nonce, plain, connection), nil
}

func (s *Service) openDNS(connection, sealed []byte) (dnsCredentials, error) {
	var credentials dnsCredentials
	if len(s.secret) < 32 || len(connection) != 16 || len(sealed) < 1+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || sealed[0] != 1 {
		return credentials, ErrInvalid
	}
	key := dnsKey(s.secret)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return credentials, ErrInvalid
	}
	nonce := sealed[1 : 1+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, sealed[1+aead.NonceSize():], connection)
	if err != nil || json.Unmarshal(plain, &credentials) != nil {
		return dnsCredentials{}, ErrInvalid
	}
	return credentials, nil
}

func validateDNSCredentials(provider string, input json.RawMessage) (dnsCredentials, error) {
	var credentials dnsCredentials
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&credentials) != nil || decoder.Decode(new(any)) != io.EOF {
		return credentials, ErrInvalid
	}
	switch provider {
	case "cloudflare", "dnspod", "bunny":
		if credentials.Token == "" || credentials != (dnsCredentials{Token: credentials.Token}) || strings.IndexFunc(credentials.Token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
			return dnsCredentials{}, ErrInvalid
		}
		if provider == "dnspod" {
			id, secret, ok := strings.Cut(credentials.Token, ",")
			n, err := strconv.ParseUint(id, 10, 64)
			if !ok || err != nil || n == 0 || secret == "" || strings.Contains(secret, ",") {
				return dnsCredentials{}, ErrInvalid
			}
		}
	case "rfc2136":
		if credentials.Token != "" {
			return dnsCredentials{}, ErrInvalid
		}
		if credentials.Server == "" || credentials.KeyName == "" || credentials.KeySecret == "" || len(credentials.KeySecret) > 512 {
			return dnsCredentials{}, ErrInvalid
		}
		address, err := netip.ParseAddr(credentials.Server)
		if err != nil {
			endpoint, err := netip.ParseAddrPort(credentials.Server)
			if err != nil || endpoint.Port() != 53 {
				return dnsCredentials{}, ErrInvalid
			}
			address = endpoint.Addr()
		}
		if !netpolicy.PublicIP(address) {
			return dnsCredentials{}, ErrInvalid
		}
		if _, ok := dns.IsDomainName(credentials.KeyName); !ok || credentials.KeyName == "." {
			return dnsCredentials{}, ErrInvalid
		}
		if key, err := base64.StdEncoding.Strict().DecodeString(credentials.KeySecret); err != nil || len(key) == 0 {
			return dnsCredentials{}, ErrInvalid
		}
		credentials.Server = netip.AddrPortFrom(address, 53).String()
		if credentials.Algorithm == "" {
			credentials.Algorithm = "hmac-sha256"
		}
		switch credentials.Algorithm {
		case "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512":
		default:
			return dnsCredentials{}, ErrInvalid
		}
	default:
		return dnsCredentials{}, ErrInvalid
	}
	raw, err := json.Marshal(credentials)
	if err != nil || len(raw)+1+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead > dnsCredentialCapacity {
		return dnsCredentials{}, ErrInvalid
	}
	return credentials, nil
}

var excludedDNSPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// DNS record values do not open sockets. Update servers have a separate,
// stricter policy and must be pinned to a public address on port 53.
func publicDNSAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	if ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, prefix := range excludedDNSPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func makeDNSProvider(provider, zone string, credentials dnsCredentials) (dnsProvider, error) {
	// Recheck credentials saved by older versions before dialing an endpoint.
	raw, err := json.Marshal(credentials)
	if err != nil {
		return nil, ErrInvalid
	}
	credentials, err = validateDNSCredentials(provider, raw)
	if err != nil {
		return nil, err
	}
	switch provider {
	case "cloudflare":
		return &cloudflareZoneDNS{client: &cloudflareDNS{token: credentials.Token}, zone: zone}, nil
	case "dnspod":
		return &dnspodDNS{token: credentials.Token, zone: zone, baseURL: "https://api.dnspod.com", httpClient: providerHTTP}, nil
	case "bunny":
		return &bunnyDNS{token: credentials.Token, zone: zone, baseURL: "https://api.bunny.net", httpClient: providerHTTP}, nil
	case "rfc2136":
		return &rfc2136DNS{credentials: credentials, zone: zone}, nil
	default:
		return nil, ErrInvalid
	}
}

func (s *Service) CreateDNSConnection(ctx context.Context, actor, project, key string, input DNSConnectionInput) (DNSConnection, error) {
	if !validID(actor) || !validID(project) || !validKey(key) {
		return DNSConnection{}, ErrInvalid
	}
	zone, err := normalizeZone(input.Zone)
	if err != nil {
		return DNSConnection{}, err
	}
	credentials, err := validateDNSCredentials(input.Provider, input.Credentials)
	if err != nil {
		return DNSConnection{}, err
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return DNSConnection{}, err
	}
	defer tx.Rollback()
	access, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return DNSConnection{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return DNSConnection{}, err
	}
	digestInput := append([]byte("cdn.dns.connection|"+project+"|"+zone+"|"+input.Provider+"|"), input.Credentials...)
	digest := sha256.Sum256(digestInput)
	if found, result, lookupErr := idempotency(ctx, tx, actor, project, "cdn.dns.connection", key, digest, true); lookupErr != nil {
		return DNSConnection{}, lookupErr
	} else if found {
		if len(result) != 16 {
			return DNSConnection{}, ErrConflict
		}
		connection, loadErr := loadDNSConnectionTx(ctx, tx, project, hex.EncodeToString(result))
		if loadErr == nil {
			_ = tx.Commit()
		}
		return connection, loadErr
	}
	id, err := newID()
	if err != nil {
		return DNSConnection{}, err
	}
	idRaw := mustBytes16(id)
	sealed, err := s.sealDNS(idRaw, credentials)
	if err != nil {
		return DNSConnection{}, err
	}
	provider, err := s.providers(input.Provider, zone, credentials)
	if err != nil {
		return DNSConnection{}, err
	}
	if err = tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return DNSConnection{}, err
	}
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	_, err = provider.Lookup(probe, zone)
	cancel()
	if err != nil {
		return DNSConnection{}, ruleError("dns_probe_failed", "DNS 授权或服务商连接验证失败", ErrConflict)
	}
	tx, err = s.begin(ctx, true)
	if err != nil {
		return DNSConnection{}, err
	}
	defer tx.Rollback()
	access, err = authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return DNSConnection{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return DNSConnection{}, err
	}
	if found, result, lookupErr := idempotency(ctx, tx, actor, project, "cdn.dns.connection", key, digest, true); lookupErr != nil {
		return DNSConnection{}, lookupErr
	} else if found {
		if len(result) != 16 {
			return DNSConnection{}, ErrConflict
		}
		connection, loadErr := loadDNSConnectionTx(ctx, tx, project, hex.EncodeToString(result))
		if loadErr == nil {
			_ = tx.Commit()
		}
		return connection, loadErr
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO dns_connections
 (id,project_id,zone,provider,credential_ref,state) VALUES(UNHEX(?),UNHEX(?),?,?,?,'valid')`,
		id, project, zone, input.Provider, sealed)
	if err != nil {
		if isDuplicate(err) {
			return DNSConnection{}, ErrConflict
		}
		return DNSConnection{}, err
	}
	if err = saveIdempotency(ctx, tx, actor, project, "cdn.dns.connection", key, digest, idRaw); err != nil {
		return DNSConnection{}, err
	}
	if err = recordAudit(ctx, tx, access.orgID, actor, "cdn.dns.connection", id, digest[:]); err != nil {
		return DNSConnection{}, err
	}
	if err = tx.Commit(); err != nil {
		return DNSConnection{}, err
	}
	return DNSConnection{ID: id, ProjectID: project, Zone: zone, Provider: input.Provider, State: "valid"}, nil
}

func loadDNSConnectionTx(ctx context.Context, tx *sql.Tx, project, id string) (DNSConnection, error) {
	var connection DNSConnection
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),zone,provider,state
 FROM dns_connections WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, id, project).
		Scan(&connection.ID, &connection.ProjectID, &connection.Zone, &connection.Provider, &connection.State)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSConnection{}, ErrNotFound
	}
	return connection, err
}

func (s *Service) ListDNSConnections(ctx context.Context, actor, project string) ([]DNSConnection, error) {
	if !validID(actor) || !validID(project) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = authorizeProject(ctx, tx, actor, project, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),zone,provider,state
 FROM dns_connections WHERE project_id=UNHEX(?) ORDER BY zone,id`, project)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSConnection
	for rows.Next() {
		var item DNSConnection
		if err := rows.Scan(&item.ID, &item.ProjectID, &item.Zone, &item.Provider, &item.State); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) loadDNSCredentialTx(ctx context.Context, tx *sql.Tx, project, id string) (DNSConnection, dnsCredentials, error) {
	var connection DNSConnection
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),zone,provider,state,credential_ref
 FROM dns_connections WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`, id, project).
		Scan(&connection.ID, &connection.ProjectID, &connection.Zone, &connection.Provider, &connection.State, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSConnection{}, dnsCredentials{}, ErrNotFound
	}
	if err != nil {
		return DNSConnection{}, dnsCredentials{}, err
	}
	credentials, err := s.openDNS(mustBytes16(connection.ID), sealed)
	return connection, credentials, err
}

func (s *Service) ApplyDNSRecord(ctx context.Context, actor, project, connectionID, key string, input DNSRecordInput) (DNSChange, error) {
	if !validID(actor) || !validID(project) || !validID(connectionID) || !validID(input.ClaimID) || !validKey(key) {
		return DNSChange{}, ErrInvalid
	}
	recordType := strings.ToUpper(input.Type)
	if (recordType != "A" && recordType != "AAAA" && recordType != "CNAME" && recordType != "TXT") ||
		len(input.Values) == 0 || len(input.Values) > maxDNSValues || input.TTL < 30 || input.TTL > 86400 {
		return DNSChange{}, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return DNSChange{}, err
	}
	defer tx.Rollback()
	if _, err = authorizeProject(ctx, tx, actor, project, true); err != nil {
		return DNSChange{}, err
	}
	var domain string
	err = tx.QueryRowContext(ctx, `SELECT CAST(d.canonical_name AS CHAR) FROM domain_claims d
 JOIN cdn_sites s ON s.id=d.site_id WHERE d.id=UNHEX(?) AND d.verified_at IS NOT NULL
 AND d.released_at IS NULL AND s.project_id=UNHEX(?) FOR UPDATE`, input.ClaimID, project).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSChange{}, ErrNotFound
	}
	if err != nil {
		return DNSChange{}, err
	}
	connection, credentials, err := s.loadDNSCredentialTx(ctx, tx, project, connectionID)
	if err != nil {
		return DNSChange{}, err
	}
	if connection.State != "valid" {
		return DNSChange{}, ErrConflict
	}
	name, err := normalizeManagedRecordName(input.Name, domain, recordType, connection.Zone)
	if err != nil {
		return DNSChange{}, err
	}
	values, err := normalizeDNSValues(recordType, input.Values, connection.Zone)
	if err != nil {
		return DNSChange{}, err
	}
	input.Name, input.Type, input.Values = name, recordType, values
	payload, err := json.Marshal(input)
	if err != nil {
		return DNSChange{}, err
	}
	digest := sha256.Sum256(payload)
	requestKey := sha256.Sum256([]byte("cdn.dns.record\x00" + actor + "\x00" + key))
	change := DNSChange{ConnectionID: connectionID, ClaimID: input.ClaimID, Name: name, Type: recordType, After: values}
	var priorDigest, beforeRaw []byte
	var leased bool
	var attempt uint64
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),state,request_digest,before_value,COALESCE(lease_until>UTC_TIMESTAMP(6),FALSE),attempt
 FROM dns_changes WHERE connection_id=UNHEX(?) AND request_key=? FOR UPDATE`, connectionID, requestKey[:]).
		Scan(&change.ID, &change.State, &priorDigest, &beforeRaw, &leased, &attempt)
	switch {
	case err == nil:
		if !bytes.Equal(priorDigest, digest[:]) || json.Unmarshal(beforeRaw, &change.Before) != nil {
			return DNSChange{}, ErrConflict
		}
		if change.State != "pending" || leased {
			return change, nil
		}
	case !errors.Is(err, sql.ErrNoRows):
		return DNSChange{}, err
	}
	if recordType != "TXT" {
		var managed bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM cdn_steering_policies WHERE claim_id=UNHEX(?))`, input.ClaimID).Scan(&managed); err != nil {
			return DNSChange{}, err
		}
		if managed {
			return DNSChange{}, ruleError("steering_enabled", "请先关闭自动调度再修改地址记录", ErrConflict)
		}
	}
	provider, err := s.providers(connection.Provider, connection.Zone, credentials)
	if err != nil {
		return DNSChange{}, err
	}
	if change.ID != "" {
		// Reclaim an interrupted write only while no newer write has superseded it.
		attempt++
		_, err = tx.ExecContext(ctx, `UPDATE dns_changes SET attempt=?,lease_until=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE WHERE id=UNHEX(?)`, attempt, change.ID)
		if err != nil {
			return DNSChange{}, err
		}
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE dns_changes SET state='failed',lease_until=NULL WHERE connection_id=UNHEX(?)
 AND record_name=? AND record_type=? AND state='pending' AND lease_until<=UTC_TIMESTAMP(6)`, connectionID, name, recordType)
		if err != nil {
			return DNSChange{}, err
		}
		var busy bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dns_changes WHERE connection_id=UNHEX(?) AND record_name=?
 AND record_type=? AND state='pending')`, connectionID, name, recordType).Scan(&busy); err != nil {
			return DNSChange{}, err
		}
		if busy {
			return DNSChange{}, ErrConflict
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		records, err := provider.Lookup(lookupCtx, name)
		cancel()
		if err != nil {
			return DNSChange{}, ruleError("dns_lookup_failed", "读取现有 DNS 记录失败", ErrConflict)
		}
		change.Before = []string{}
		for _, record := range records {
			if strings.EqualFold(record.Type, recordType) && strings.EqualFold(record.Name, name) {
				change.Before = append(change.Before, record.Data...)
			}
		}
		sort.Strings(change.Before)
		beforeRaw, _ = json.Marshal(change.Before)
		afterRaw, _ := json.Marshal(values)
		change.ID, err = newID()
		if err != nil {
			return DNSChange{}, err
		}
		attempt = 1
		_, err = tx.ExecContext(ctx, `INSERT INTO dns_changes
 (id,connection_id,claim_id,request_key,request_digest,record_name,record_type,ttl,before_value,after_value,state,lease_until)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,?,?,?,'pending',UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE)`,
			change.ID, connectionID, input.ClaimID, requestKey[:], digest[:], name, recordType, input.TTL, beforeRaw, afterRaw)
		if err != nil {
			return DNSChange{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return DNSChange{}, err
	}
	replaceCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	applyErr := provider.Replace(replaceCtx, name, recordType, values, input.TTL)
	cancel()
	change.State = "applied"
	if applyErr != nil {
		change.State = "failed"
	}
	settle, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	result, err := s.db.ExecContext(settle, `UPDATE dns_changes SET state=?,lease_until=NULL
 WHERE id=UNHEX(?) AND state='pending' AND attempt=?`, change.State, change.ID, attempt)
	if err != nil {
		return DNSChange{}, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return DNSChange{}, ErrConflict
	}
	if applyErr != nil {
		return DNSChange{}, ruleError("dns_apply_failed", "DNS 更新未完成，请核对服务商当前记录", ErrConflict)
	}
	return change, nil
}

func withinDNSZone(domain, zone string) bool {
	return zone != "" && (domain == zone || strings.HasSuffix(domain, "."+zone))
}

func normalizeManagedRecordName(input, domain, recordType, zone string) (string, error) {
	input = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(input)), ".")
	if input == "" || input == "@" {
		input = domain
	}
	if !withinDNSZone(domain, zone) {
		return "", ErrConflict
	}
	if input == domain {
		return input, nil
	}
	if recordType == "TXT" && input == "_acme-challenge."+domain {
		return input, nil
	}
	return "", ErrConflict
}

func normalizeDNSValues(recordType string, values []string, zone string) ([]string, error) {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if len(value) == 0 || len(value) > 2048 {
			return nil, ErrInvalid
		}
		normalized := value
		switch recordType {
		case "A", "AAAA":
			address, err := netip.ParseAddr(value)
			if err != nil || !publicDNSAddress(address) ||
				(recordType == "A" && !address.Is4()) || (recordType == "AAAA" && !address.Is6()) {
				return nil, ErrInvalid
			}
			normalized = address.String()
		case "CNAME":
			target, err := normalizeHostname(value, true)
			if err != nil || !strings.HasSuffix(target, "."+zone) {
				return nil, ErrConflict
			}
			normalized = target
		case "TXT":
			if strings.ContainsAny(value, "\r\n\x00") {
				return nil, ErrInvalid
			}
		}
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	if recordType == "CNAME" && len(out) != 1 {
		return nil, ErrInvalid
	}
	sort.Strings(out)
	return out, nil
}

type cloudflareDNS struct {
	token string
}

type cloudflareEnvelope struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
}

func (c *cloudflareDNS) api(ctx context.Context, method, path string, body, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, "https://api.cloudflare.com/client/v4"+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := providerHTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return err
	}
	var envelope cloudflareEnvelope
	if json.Unmarshal(raw, &envelope) != nil || !envelope.Success || response.StatusCode < 200 || response.StatusCode >= 300 {
		return errors.New("cloudflare API rejected request")
	}
	if out != nil {
		return json.Unmarshal(envelope.Result, out)
	}
	return nil
}

func (c *cloudflareDNS) zoneID(ctx context.Context, zone string) (string, error) {
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.api(ctx, http.MethodGet, "/zones?name="+zone+"&status=active", nil, &zones); err != nil || len(zones) == 0 || !strings.EqualFold(zones[0].Name, zone) {
		return "", errors.New("zone unavailable")
	}
	return zones[0].ID, nil
}

type cloudflareZoneDNS struct {
	client *cloudflareDNS
	zone   string
}

func (c *cloudflareZoneDNS) zoneID(ctx context.Context) (string, error) {
	var zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.client.api(ctx, http.MethodGet, "/zones?name="+c.zone+"&status=active", nil, &zones); err != nil || len(zones) == 0 || !strings.EqualFold(zones[0].Name, c.zone) {
		return "", errors.New("zone unavailable")
	}
	return zones[0].ID, nil
}

func (c *cloudflareZoneDNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	zoneID, err := c.zoneID(ctx)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		TTL     uint32 `json:"ttl"`
	}
	if err := c.client.api(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?name="+name, nil, &rows); err != nil {
		return nil, err
	}
	out := make([]storedDNSRecord, 0, len(rows))
	for _, row := range rows {
		if !strings.EqualFold(name, row.Name) {
			continue
		}
		if row.Type == "TXT" {
			if unquoted, err := strconv.Unquote(row.Content); err == nil {
				row.Content = unquoted
			}
		}
		out = append(out, storedDNSRecord{Name: row.Name, Type: row.Type, TTL: row.TTL, Data: []string{row.Content}})
	}
	return out, nil
}

func (c *cloudflareZoneDNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	zoneID, err := c.zoneID(ctx)
	if err != nil {
		return err
	}
	var records []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	if err := c.client.api(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?type="+kind+"&name="+name, nil, &records); err != nil {
		return err
	}
	for _, record := range records {
		if !strings.EqualFold(record.Name, name) || !strings.EqualFold(record.Type, kind) {
			return ErrConflict
		}
	}
	used := 0
	for _, value := range values {
		if kind == "TXT" {
			value = strconv.Quote(value)
		}
		payload := map[string]any{"type": kind, "name": name, "content": value, "ttl": ttl}
		if used < len(records) {
			err = c.client.api(ctx, http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+records[used].ID, payload, nil)
			used++
		} else {
			err = c.client.api(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", payload, nil)
		}
		if err != nil {
			return err
		}
	}
	for _, old := range records[used:] {
		if err := c.client.api(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+old.ID, nil, nil); err != nil {
			return err
		}
	}
	return nil
}

type rfc2136DNS struct {
	credentials dnsCredentials
	zone        string
}

func (r *rfc2136DNS) endpoint() (string, string, string) {
	server := r.credentials.Server
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	key := dns.Fqdn(r.credentials.KeyName)
	algorithm := map[string]string{"hmac-sha1": dns.HmacSHA1, "hmac-sha224": dns.HmacSHA224, "hmac-sha256": dns.HmacSHA256,
		"hmac-sha384": dns.HmacSHA384, "hmac-sha512": dns.HmacSHA512}[r.credentials.Algorithm]
	return server, key, algorithm
}

func (r *rfc2136DNS) exchange(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	server, key, algorithm := r.endpoint()
	// Recheck at the actual egress boundary even for a persisted provider.
	endpoint, err := netip.ParseAddrPort(server)
	if err != nil || endpoint.Port() != 53 || !netpolicy.PublicIP(endpoint.Addr()) {
		return nil, ErrInvalid
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range local {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || prefix.Addr().Unmap() == endpoint.Addr() {
			return nil, ErrInvalid
		}
	}
	message.SetTsig(key, algorithm, 300, time.Now().Unix())
	client := &dns.Client{Timeout: 10 * time.Second, TsigSecret: map[string]string{key: r.credentials.KeySecret}}
	answer, _, err := client.ExchangeContext(ctx, message, server)
	if err != nil {
		return nil, err
	}
	if answer.Truncated {
		client.Net = "tcp"
		answer, _, err = client.ExchangeContext(ctx, message, server)
	}
	if err != nil {
		return nil, err
	}
	if answer == nil || answer.Truncated || answer.IsTsig() == nil || !strings.EqualFold(answer.IsTsig().Hdr.Name, key) ||
		answer.IsTsig().Error != 0 || answer.Opcode != message.Opcode {
		return nil, errors.New("invalid DNS response")
	}
	return answer, nil
}

func (r *rfc2136DNS) Lookup(ctx context.Context, name string) ([]storedDNSRecord, error) {
	group := make(map[string]*storedDNSRecord)
	for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT} {
		query := new(dns.Msg)
		query.SetQuestion(dns.Fqdn(name), kind)
		query.RecursionDesired = false
		answer, err := r.exchange(ctx, query)
		if err != nil {
			return nil, err
		}
		if answer.Rcode == dns.RcodeNameError {
			continue
		}
		if answer.Rcode != dns.RcodeSuccess {
			return nil, fmt.Errorf("DNS lookup rejected: %s", dns.RcodeToString[answer.Rcode])
		}
		for _, rr := range answer.Answer {
			header := rr.Header()
			if header.Rrtype != kind || !strings.EqualFold(header.Name, dns.Fqdn(name)) {
				continue
			}
			key := header.Name + "|" + dns.TypeToString[header.Rrtype]
			item := group[key]
			if item == nil {
				item = &storedDNSRecord{Name: strings.TrimSuffix(strings.ToLower(header.Name), "."), Type: dns.TypeToString[header.Rrtype], TTL: header.Ttl}
				group[key] = item
			}
			switch value := rr.(type) {
			case *dns.A:
				item.Data = append(item.Data, value.A.String())
			case *dns.AAAA:
				item.Data = append(item.Data, value.AAAA.String())
			case *dns.CNAME:
				item.Data = append(item.Data, value.Target)
			case *dns.TXT:
				item.Data = append(item.Data, strings.Join(value.Txt, ""))
			}
		}
	}
	out := make([]storedDNSRecord, 0, len(group))
	for _, item := range group {
		out = append(out, *item)
	}
	return out, nil
}

func (r *rfc2136DNS) Replace(ctx context.Context, name, kind string, values []string, ttl uint32) error {
	existing, err := r.Lookup(ctx, name)
	if err != nil {
		return err
	}
	update := new(dns.Msg)
	update.SetUpdate(dns.Fqdn(r.zone))
	for _, record := range existing {
		if record.Type != kind || !strings.EqualFold(record.Name, name) {
			continue
		}
		for _, value := range record.Data {
			rr, err := makeDNSRR(name, kind, value, record.TTL)
			if err != nil {
				return err
			}
			rr.Header().Class = dns.ClassNONE
			rr.Header().Ttl = 0
			update.Remove([]dns.RR{rr})
		}
	}
	for _, value := range values {
		rr, err := makeDNSRR(name, kind, value, ttl)
		if err != nil {
			return err
		}
		update.Insert([]dns.RR{rr})
	}
	if len(update.Ns) == 0 {
		return nil
	}
	answer, err := r.exchange(ctx, update)
	if err != nil {
		return err
	}
	if answer.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("DNS update rejected: %s", dns.RcodeToString[answer.Rcode])
	}
	return nil
}

func makeDNSRR(name, kind, value string, ttl uint32) (dns.RR, error) {
	prefix := dns.Fqdn(name) + " " + strconv.Itoa(int(ttl)) + " IN "
	switch kind {
	case "A":
		return dns.NewRR(prefix + "A " + value)
	case "AAAA":
		return dns.NewRR(prefix + "AAAA " + value)
	case "CNAME":
		return dns.NewRR(prefix + "CNAME " + dns.Fqdn(value))
	case "TXT":
		var chunks []string
		for rest := value; len(rest) > 0; {
			n := min(len(rest), 255)
			chunks = append(chunks, rest[:n])
			rest = rest[n:]
		}
		if len(chunks) == 0 {
			chunks = []string{""}
		}
		return &dns.TXT{
			Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
			Txt: chunks,
		}, nil
	default:
		return nil, ErrInvalid
	}
}

// ChallengeTXT modifies only the ACME token, never the owner's entire RRset.
func (r *rfc2136DNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	rr, err := makeDNSRR(name, "TXT", value, ttl)
	if err != nil {
		return err
	}
	update := new(dns.Msg)
	update.SetUpdate(dns.Fqdn(r.zone))
	if add {
		update.Insert([]dns.RR{rr})
	} else {
		update.Remove([]dns.RR{rr})
	}
	answer, err := r.exchange(ctx, update)
	if err != nil {
		return err
	}
	if answer.Rcode != dns.RcodeSuccess {
		return ErrConflict
	}
	return nil
}

func (c *cloudflareZoneDNS) ChallengeTXT(ctx context.Context, name, value string, ttl uint32, add bool) error {
	zone, err := c.zoneID(ctx)
	if err != nil {
		return err
	}
	path := "/zones/" + zone + "/dns_records"
	if add {
		return c.client.api(ctx, http.MethodPost, path, map[string]any{"type": "TXT", "name": name, "content": strconv.Quote(value), "ttl": ttl}, nil)
	}
	var records []struct{ ID, Name, Type, Content string }
	if err = c.client.api(ctx, http.MethodGet, path+"?type=TXT&name="+name+"&per_page=500", nil, &records); err != nil {
		return err
	}
	for _, rr := range records {
		if strings.EqualFold(rr.Name, name) && rr.Type == "TXT" && (rr.Content == value || rr.Content == strconv.Quote(value)) {
			return c.client.api(ctx, http.MethodDelete, path+"/"+rr.ID, nil, nil)
		}
	}
	return nil
}
