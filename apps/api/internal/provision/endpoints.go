package provision

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"

	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/policy"
)

func (s *Service) CreateEndpoint(ctx context.Context, actor, key string, input CreateEndpointInput) (EndpointRecord, error) {
	if !validKey(key) || !validID(actor) || !validID(input.ServiceID) || !validID(input.MachineID) ||
		(input.GroupID == "") != (input.GroupRevision == 0) || input.GroupID != "" && !validID(input.GroupID) ||
		input.Port == 0 || input.ListenPort < 1024 || input.Weight > 1000 || input.NodeName != "" && !validName(input.NodeName, 96) {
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
	var profile policy.Profile
	var rawOptions []byte
	err = tx.QueryRowContext(ctx, `SELECT protocol,link_transport,security_mode,flow_key,client_options FROM proxy_services
 WHERE id=UNHEX(?) AND org_id=UNHEX(?) FOR UPDATE`, input.ServiceID, PlatformScopeID).
		Scan(&profile.Protocol, &profile.Transport, &profile.Security, &profile.Flow, &rawOptions)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointRecord{}, ErrNotFound
	}
	if err != nil {
		return EndpointRecord{}, err
	}
	if !validEndpointAddress(profile, rawOptions, input.Host) {
		return EndpointRecord{}, ErrInvalid
	}
	expected := subscription.EndpointTransport(profile.Transport)
	if input.Transport == "" {
		input.Transport = expected
	}
	if input.Transport != expected {
		return EndpointRecord{}, ErrInvalid
	}
	var tlsRef []byte
	if profile.Security == "tls" {
		tlsRef, err = decodeHex32(input.TLSCertificateSHA256)
		if err != nil {
			return EndpointRecord{}, ErrInvalid
		}
	} else if input.TLSCertificateSHA256 != "" {
		return EndpointRecord{}, ErrInvalid
	}
	parts := []any{"proxy.endpoint.create", input.ServiceID, input.Host, input.Port, input.Transport,
		input.MachineID, input.ListenAddress, input.ListenPort, input.TLSCertificateSHA256, input.Weight}
	// Preserve existing idempotency keys when the caller uses the legacy form.
	if input.NodeName != "" {
		parts = append(parts, input.NodeName)
	}
	if input.GroupID != "" {
		parts = append(parts, input.GroupID, input.GroupRevision)
	}
	digest, err := digestJSON(parts...)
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
 FROM machines m WHERE m.id=? AND m.org_id=UNHEX(?) FOR UPDATE`, machineRaw, PlatformScopeID).Scan(&lifecycle, &forwardBound)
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
	if err = checkNodePort(ctx, tx, input.MachineID, input.Transport, input.ListenPort); err != nil {
		return EndpointRecord{}, err
	}
	if err = checkAddressAlias(ctx, tx, input.ServiceID, input.Host, input.Port); err != nil {
		return EndpointRecord{}, err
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
	if input.NodeName == "" {
		input.NodeName = input.Host[:min(85, len(input.Host))] + " · " + strconv.Itoa(int(input.ListenPort))
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO proxy_nodes(id,endpoint_id,machine_id,name)
 VALUES(UNHEX(?),UNHEX(?),?,?)`, mustNewID(), endpointID, machineRaw, input.NodeName); err != nil {
		return EndpointRecord{}, err
	}
	if err := subscription.EnsureRealmTx(ctx, tx); err != nil {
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
	if input.GroupID != "" {
		if err = joinNodeGroup(ctx, tx, input.GroupID, input.GroupRevision, endpointID); err != nil {
			return EndpointRecord{}, err
		}
		if err = recordAudit(ctx, tx, actor, "proxy.node.join_group", mustDecode(input.GroupID), digest); err != nil {
			return EndpointRecord{}, err
		}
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

func validEndpointAddress(profile policy.Profile, rawOptions []byte, host string) bool {
	options, err := subscription.ParseServiceOptions(profile, rawOptions)
	return err == nil && options.ValidForHost(host) && subscription.ValidEndpointHost(host, profile.Security)
}

const selectEndpoint = `SELECT LOWER(HEX(n.id)),p.enabled,LOWER(HEX(e.id)),e.catalog_revision,LOWER(HEX(e.service_id)),e.host,e.port,e.transport,
 LOWER(HEX(p.machine_id)),p.listen_ip,p.listen_port,p.tls_certificate_sha256,p.weight,e.published_revision
 FROM proxy_endpoints e JOIN proxy_endpoint_placements p ON p.endpoint_id=e.id
 JOIN proxy_nodes n ON n.endpoint_id=p.endpoint_id AND n.machine_id=p.machine_id
 JOIN machines m ON m.id=p.machine_id AND m.org_id=UNHEX(?)`

func loadEndpointTx(ctx context.Context, tx *sql.Tx, endpointID, machineID string) (EndpointRecord, error) {
	// Idempotent replays can outlive a migration. Prefer the original
	// placement for legacy multi-machine endpoints, then the current owner.
	return scanEndpoint(tx.QueryRowContext(ctx, selectEndpoint+` WHERE e.id=UNHEX(?)
 ORDER BY (p.machine_id=UNHEX(?)) DESC,n.id LIMIT 1`, PlatformScopeID, endpointID, machineID))
}

func scanEndpoint(row interface{ Scan(...any) error }) (EndpointRecord, error) {
	var record EndpointRecord
	var listenIP, cert []byte
	var published sql.NullInt64
	err := row.Scan(&record.NodeID, &record.Enabled, &record.ID, &record.Revision, &record.ServiceID, &record.Host, &record.Port, &record.Transport, &record.MachineID, &listenIP, &record.ListenPort, &cert, &record.Weight, &published)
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
	tx, err := s.staffPage(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, selectEndpoint+` JOIN proxy_services s ON s.id=e.service_id WHERE s.org_id=UNHEX(?)
 AND (?='' OR n.id>UNHEX(?)) ORDER BY n.id LIMIT ?`, PlatformScopeID, PlatformScopeID, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]EndpointRecord, 0, limit+1)
	for rows.Next() {
		item, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
