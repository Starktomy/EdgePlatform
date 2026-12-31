package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"edge.local/platform/apps/api/internal/machineresources"
)

// Budget is an admission policy, not a promise about measured throughput.
// The absent policy intentionally preserves the grants of upgraded machines.
type Budget struct {
	Region    string `json:"region"`
	Facility  string `json:"facility"`
	Routing   bool   `json:"routing"`
	CDN       bool   `json:"cdn"`
	Proxy     bool   `json:"proxy"`
	Capacity  uint32 `json:"capacity_mbps"`
	CDNRate   uint32 `json:"cdn_mbps"`
	ProxyRate uint32 `json:"proxy_mbps"`
}
type Listener struct {
	IP        string `json:"ip"`
	Transport string `json:"transport"`
	Port      uint16 `json:"port"`
	Module    string `json:"module"`
	Status    string `json:"status"`
	V6Only    bool   `json:"v6_only"`
	Revision  string `json:"revision"`
}
type Membership struct {
	Name     string `json:"name"`
	Region   string `json:"region"`
	Enabled  bool   `json:"enabled"`
	Draining bool   `json:"draining"`
	Weight   uint32 `json:"weight"`
	Sites    int    `json:"sites"`
}

// Only expose host address intent here. The network plan contains other
// information that is restricted to network operators.
type AddressIntent struct {
	Address  string `json:"address"`
	Mode     string `json:"mode"`
	Device   string `json:"device,omitempty"`
	MaskBits uint32 `json:"mask_bits,omitempty"`
}
type Resources struct {
	Addresses       []AddressIntent `json:"addresses"`
	NetworkRevision string          `json:"network_revision,omitempty"`
	Revision        string          `json:"revision"`
	Policy          Budget          `json:"policy"`
	Configured      bool            `json:"configured"`
	Network         json.RawMessage `json:"network,omitempty"`
	ObservedAt      string          `json:"observed_at,omitempty"`
	Fresh           bool            `json:"fresh"`
	Listeners       []Listener      `json:"listeners"`
	Clusters        []Membership    `json:"clusters"`
	Impact          Impact          `json:"impact"`
}
type Impact struct {
	Sites        int    `json:"sites"`
	AtRiskSites  int    `json:"at_risk_sites"`
	Nodes        int    `json:"proxy_nodes"`
	Entrances    int    `json:"proxy_entries"`
	AtRiskNodes  int    `json:"at_risk_nodes"`
	Forward      bool   `json:"forward_active"`
	Connections  int64  `json:"leased_slots"`
	Addresses    int    `json:"addresses"`
	Peers        int    `json:"peers"`
	Prefixes     int    `json:"prefixes"`
	Tunnels      int    `json:"tunnels"`
	Pending      int    `json:"pending"`
	Confirmation string `json:"confirmation,omitempty"`
}

func (c Command) configure(ctx context.Context, tx *sql.Tx, state string) (Result, error) {
	v := c.Policy
	if v == nil || c.Revision == 0 || v.Region != "" && !validText(v.Region, 96) || v.Facility != "" && !validText(v.Facility, 96) ||
		v.Capacity > 100000000 || uint64(v.CDNRate)+uint64(v.ProxyRate) > uint64(v.Capacity) || !v.CDN && v.CDNRate > 0 || !v.Proxy && v.ProxyRate > 0 {
		return Result{}, ErrInvalid
	}
	if state == "revoked" {
		return Result{}, ErrConflict
	}
	if !v.Proxy {
		machine, _ := hex.DecodeString(c.MachineID)
		if err := machineresources.ReapStoppedProxy(ctx, tx, machine); err != nil {
			return Result{}, err
		}
	}
	var blocked bool
	err := tx.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM assignments WHERE machine_id=UNHEX(?) AND retired_at IS NULL AND
 ((module=2 AND NOT ?) OR (module=3 AND NOT ?) OR (module=4 AND NOT ? AND
 (id<>machine_id OR resource_id<>machine_id OR
 EXISTS(SELECT 1 FROM listener_claims lc WHERE lc.assignment_id=assignments.id AND lc.status<>'released') OR
 EXISTS(SELECT 1 FROM singbox_controls sc WHERE sc.machine_id=assignments.machine_id) OR
 EXISTS(SELECT 1 FROM singbox_releases sr WHERE sr.machine_id=assignments.machine_id AND sr.expires_at>UTC_TIMESTAMP(6)) OR
 EXISTS(SELECT 1 FROM forward_releases fr WHERE fr.machine_id=assignments.machine_id AND fr.expires_at>UTC_TIMESTAMP(6)))))) OR
 (NOT ? AND EXISTS(SELECT 1 FROM cdn_placements WHERE machine_id=UNHEX(?))) OR
 (NOT ? AND (EXISTS(SELECT 1 FROM proxy_endpoint_placements WHERE machine_id=UNHEX(?) AND enabled)
 OR EXISTS(SELECT 1 FROM forward_control WHERE machine_id=UNHEX(?))))`,
		c.MachineID, v.Routing, v.CDN, v.Proxy, v.CDN, c.MachineID, v.Proxy, c.MachineID, c.MachineID).Scan(&blocked)
	if err != nil {
		return Result{}, err
	}
	if blocked {
		return Result{}, ErrConflict
	}
	res, err := tx.ExecContext(ctx, "UPDATE machines SET metadata_revision=metadata_revision+1 WHERE id=UNHEX(?) AND metadata_revision=?", c.MachineID, c.Revision)
	if err != nil {
		return Result{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Result{}, err
	} else if n != 1 {
		return Result{}, ErrPrecondition
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_resource_policies(machine_id,region,facility,allow_routing,allow_cdn,allow_proxy,capacity_mbps,cdn_mbps,proxy_mbps)
 VALUES(UNHEX(?),?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE region=VALUES(region),facility=VALUES(facility),allow_routing=VALUES(allow_routing),
 allow_cdn=VALUES(allow_cdn),allow_proxy=VALUES(allow_proxy),capacity_mbps=VALUES(capacity_mbps),cdn_mbps=VALUES(cdn_mbps),proxy_mbps=VALUES(proxy_mbps)`,
		c.MachineID, v.Region, v.Facility, v.Routing, v.CDN, v.Proxy, v.Capacity, v.CDNRate, v.ProxyRate)
	return Result{ID: c.MachineID}, err
}

func (s *Service) Resources(ctx context.Context, machine string) (Resources, error) {
	var out Resources
	if !validID(machine) {
		return out, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	v := &out.Policy
	var snapshot []byte
	err = tx.QueryRowContext(ctx, `SELECT CAST(m.metadata_revision AS CHAR),p.machine_id IS NOT NULL,COALESCE(p.region,''),COALESCE(p.facility,''),
 COALESCE(p.allow_routing,1),COALESCE(p.allow_cdn,1),COALESCE(p.allow_proxy,1),
 COALESCE(p.capacity_mbps,0),COALESCE(p.cdn_mbps,0),COALESCE(p.proxy_mbps,0),n.snapshot,
 COALESCE(DATE_FORMAT(n.received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(m.lifecycle IN ('online','draining') AND n.session_epoch=m.session_epoch AND n.received_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND AND
 EXISTS(SELECT 1 FROM machine_sessions s JOIN machine_credentials k ON k.machine_id=m.id AND k.cert_digest=s.cert_digest
 AND k.auth_epoch=m.auth_epoch AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 WHERE s.machine_id=m.id AND s.epoch=m.session_epoch AND s.lease_until>UTC_TIMESTAMP(6)),0)
 FROM machines m LEFT JOIN machine_resource_policies p ON m.id=p.machine_id LEFT JOIN machine_network_inventory n ON n.machine_id=m.id
 WHERE m.id=UNHEX(?) AND m.org_id=UNHEX(?)`, machine, scope).Scan(&out.Revision, &out.Configured, &v.Region, &v.Facility, &v.Routing, &v.CDN, &v.Proxy, &v.Capacity, &v.CDNRate, &v.ProxyRate, &snapshot, &out.ObservedAt, &out.Fresh)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	out.Network = snapshot
	out.Addresses = []AddressIntent{}
	var addresses []byte
	err = tx.QueryRowContext(ctx, `SELECT a.desired_rev,JSON_EXTRACT(ps.summary,'$.host_addresses')
 FROM assignments a JOIN router_plans r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 JOIN routing_plan_specs ps ON ps.plan_id=r.id
 WHERE a.machine_id=UNHEX(?) AND a.module=2 AND a.retired_at IS NULL`, machine).Scan(&out.NetworkRevision, &addresses)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return out, err
	}
	if len(addresses) > 0 && string(addresses) != "null" {
		if err := json.Unmarshal(addresses, &out.Addresses); err != nil {
			return out, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT INET6_NTOA(c.bind_ip),c.transport,c.port,ELT(a.module-1,'routing','cdn','proxy'),c.status,c.v6_only,c.plan_revision
 FROM listener_claims c JOIN assignments a ON a.id=c.assignment_id AND a.retired_at IS NULL
 WHERE c.machine_id=UNHEX(?) AND c.status<>'released' ORDER BY c.port,c.transport,c.bind_ip,c.status LIMIT 2048`, machine)
	if err != nil {
		return out, err
	}
	out.Listeners = []Listener{}
	for rows.Next() {
		var l Listener
		if err := rows.Scan(&l.IP, &l.Transport, &l.Port, &l.Module, &l.Status, &l.V6Only, &l.Revision); err != nil {
			rows.Close()
			return out, err
		}
		out.Listeners = append(out.Listeners, l)
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	rows, err = tx.QueryContext(ctx, `SELECT p.name,p.region,cm.enabled,pm.drain,pm.weight,
 (SELECT COUNT(*) FROM cdn_placement_clusters pc JOIN cdn_placements cp ON cp.id=pc.placement_id
 WHERE pc.pool_id=p.id AND cp.machine_id=pm.machine_id)
 FROM pool_members pm JOIN machine_pools p ON p.id=pm.pool_id
 JOIN cdn_clusters c ON c.pool_id=p.id AND c.org_id=UNHEX(?)
 JOIN cdn_cluster_members cm ON cm.member_id=pm.id WHERE pm.machine_id=UNHEX(?) ORDER BY p.name,p.region LIMIT 512`, scope, machine)
	if err != nil {
		return out, err
	}
	out.Clusters = []Membership{}
	for rows.Next() {
		var m Membership
		if err := rows.Scan(&m.Name, &m.Region, &m.Enabled, &m.Draining, &m.Weight, &m.Sites); err != nil {
			rows.Close()
			return out, err
		}
		out.Clusters = append(out.Clusters, m)
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	out.Impact, err = previewImpact(ctx, tx, machine)
	return out, err
}

// A live worker alone cannot prove that a site has been deployed there. Count
// alternatives only when the corresponding release and lease are still valid.
func previewImpact(ctx context.Context, tx *sql.Tx, machine string) (Impact, error) {
	var v Impact
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(remaining<min_ready OR domains<min_domains),0)
 FROM (
 SELECT p.site_id,COUNT(DISTINCT rs.machine_id) AS remaining,COUNT(DISTINCT rs.fault_domain) AS domains,
 MAX(COALESCE(JSON_VALUE(d.approval,'$.input.min_ready'),1)) AS min_ready,
 MAX(COALESCE(JSON_VALUE(d.approval,'$.input.min_domains'),1)) AS min_domains
 FROM cdn_placements p LEFT JOIN cdn_distributions d ON d.site_id=p.site_id
 LEFT JOIN (
 SELECT cp.site_id,cp.machine_id,m.fault_domain FROM cdn_placements cp
 JOIN machines m ON m.id=cp.machine_id AND m.lifecycle='online'
 JOIN machine_sessions s ON s.machine_id=m.id AND s.epoch=m.session_epoch AND s.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials k ON k.machine_id=m.id AND k.cert_digest=s.cert_digest AND k.auth_epoch=m.auth_epoch AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 JOIN machine_worker_health h ON h.machine_id=m.id AND h.module=3 AND h.reachable AND h.ready AND h.updated_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND
 AND h.last_probe_unix_ms BETWEEN UNIX_TIMESTAMP(UTC_TIMESTAMP(3)-INTERVAL 90 SECOND)*1000 AND UNIX_TIMESTAMP(UTC_TIMESTAMP(3)+INTERVAL 10 SECOND)*1000
 JOIN assignments a ON a.id=h.active_assignment_id AND a.machine_id=m.id AND a.module=3 AND a.active_digest=h.active_digest
 AND a.state='active' AND a.retired_at IS NULL AND a.active_rev=h.active_revision AND a.resource_id=h.active_resource_id
 JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.active_rev AND r.verified AND r.expires_at>UTC_TIMESTAMP(6)
 JOIN cdn_release_sites sites ON sites.operation_id=r.operation_id AND sites.site_id=cp.site_id
 AND (sites.serve_until IS NULL OR sites.serve_until>UTC_TIMESTAMP(6))
 WHERE cp.drain_since IS NULL
 ) rs ON rs.site_id=p.site_id AND rs.machine_id<>p.machine_id
 WHERE p.machine_id=UNHEX(?) GROUP BY p.site_id) coverage`, machine).Scan(&v.Sites, &v.AtRiskSites)
	if err != nil {
		return v, err
	}
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(1+(SELECT COUNT(*) FROM proxy_node_aliases na WHERE na.node_id=n.id)),0),
 COALESCE(SUM((SELECT COUNT(DISTINCT m.id) FROM proxy_endpoint_targets t JOIN assignments a ON a.id=t.assignment_id
 JOIN machines m ON m.id=a.machine_id AND m.lifecycle='online' JOIN machine_sessions ss ON ss.machine_id=m.id
 AND ss.epoch=m.session_epoch AND ss.lease_until>UTC_TIMESTAMP(6)
 JOIN proxy_endpoints e2 ON e2.id=t.endpoint_id JOIN proxy_endpoint_placements p2 ON p2.endpoint_id=t.endpoint_id AND p2.machine_id=m.id AND p2.enabled
 WHERE e2.service_id=e.service_id AND m.id<>p.machine_id AND t.ready_until>UTC_TIMESTAMP(6) AND a.retired_at IS NULL)<svc.min_ready),0)
 FROM proxy_endpoint_placements p JOIN proxy_endpoints e ON e.id=p.endpoint_id JOIN proxy_services svc ON svc.id=e.service_id
 LEFT JOIN proxy_nodes n ON n.endpoint_id=p.endpoint_id AND n.machine_id=p.machine_id
 WHERE p.machine_id=UNHEX(?) AND p.enabled`, machine).Scan(&v.Nodes, &v.Entrances, &v.AtRiskNodes)
	if err != nil {
		return v, err
	}
	var rev uint64
	err = tx.QueryRowContext(ctx, `SELECT m.metadata_revision,EXISTS(SELECT 1 FROM forward_control f WHERE f.machine_id=m.id AND f.active_revision>0),
 (SELECT COALESCE(SUM(l.slots),0) FROM connection_leases l WHERE l.assignment_id=m.id AND l.expires_at>UTC_TIMESTAMP(6)),
 (SELECT COUNT(*) FROM assignments a WHERE a.machine_id=m.id AND a.retired_at IS NULL AND a.desired_rev<>a.active_rev),
 (SELECT COUNT(*) FROM bgp_peers p WHERE p.plan_id=r.id AND p.enabled),
 COALESCE(JSON_LENGTH(ps.summary,'$.origin_prefixes'),0), COALESCE(JSON_LENGTH(ps.summary,'$.host_addresses'),0),
 (SELECT COUNT(*) FROM wireguard_ends w WHERE w.plan_id=r.id)+(SELECT COUNT(*) FROM routing_service_ends w WHERE w.plan_id=r.id)
 FROM machines m LEFT JOIN assignments a ON a.machine_id=m.id AND a.retired_at IS NULL AND a.module=2
 LEFT JOIN router_plans r ON r.assignment_id=a.id AND r.revision=a.active_rev LEFT JOIN routing_plan_specs ps ON ps.plan_id=r.id
 WHERE m.id=UNHEX(?) AND m.org_id=UNHEX(?)`, machine, scope).Scan(&rev, &v.Forward, &v.Connections, &v.Pending, &v.Peers, &v.Prefixes, &v.Addresses, &v.Tunnels)
	if err != nil {
		return v, err
	}
	if v.Sites+v.Nodes+v.Addresses+v.Peers+v.Prefixes+v.Tunnels+v.Pending > 0 || v.Forward || v.Connections > 0 {
		// Traffic fluctuates while the operator is reading. Require confirmation of
		// the dependency counts, not the exact number of active connections.
		frozen := v
		frozen.Connections = 0
		b, _ := json.Marshal(frozen)
		h := sha256.New()
		h.Write([]byte(machine + ":" + strconv.FormatUint(rev, 10)))
		h.Write(b)
		// Protect against same-sized replacements while a preview is open.
		rows, err := tx.QueryContext(ctx, `SELECT CONCAT('s',HEX(id),':',revision) AS dep FROM cdn_placements WHERE machine_id=UNHEX(?)
 UNION ALL SELECT CONCAT('p',HEX(p.endpoint_id),':',e.catalog_revision) FROM proxy_endpoint_placements p JOIN proxy_endpoints e ON e.id=p.endpoint_id WHERE p.machine_id=UNHEX(?) AND p.enabled
 UNION ALL SELECT CONCAT('r',HEX(id),':',active_rev,':',desired_rev) FROM assignments WHERE machine_id=UNHEX(?) AND module=2 AND retired_at IS NULL
 ORDER BY dep`, machine, machine, machine)
		if err != nil {
			return v, err
		}
		defer rows.Close()
		for rows.Next() {
			var dep string
			if err := rows.Scan(&dep); err != nil {
				return v, err
			}
			h.Write([]byte("/" + dep))
		}
		if err := rows.Err(); err != nil {
			return v, err
		}
		v.Confirmation = hex.EncodeToString(h.Sum(nil))
	}
	return v, nil
}
