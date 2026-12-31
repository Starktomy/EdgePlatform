package provision

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"edge.local/platform/apps/api/internal/machineresources"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/policy"
)

// NodeAlias is one additional advertised address. Aliases share the node's
// inbound, quota grant, credential, access policy and endpoint group rights.
type NodeAlias struct {
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

type NodeRecord struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	Revision             uint64         `json:"revision,string"`
	MachineID            string         `json:"machine_id"`
	EndpointID           string         `json:"endpoint_id"`
	EndpointRevision     uint64         `json:"endpoint_revision,string"`
	ServiceID            string         `json:"service_id"`
	Host                 string         `json:"host"`
	Port                 uint16         `json:"port"`
	Transport            string         `json:"transport"`
	ListenPort           uint16         `json:"listen_port"`
	TLSCertificateSHA256 string         `json:"tls_certificate_sha256,omitempty"`
	Weight               uint32         `json:"weight"`
	Enabled              bool           `json:"enabled"`
	Ready                bool           `json:"ready"`
	Aliases              []NodeAlias    `json:"aliases"`
	Migration            *NodeMigration `json:"migration,omitempty"`
}

type NodeMigration struct {
	Source           string `json:"source_machine_id"`
	Target           string `json:"target_machine_id"`
	ListenPort       uint16 `json:"listen_port"`
	PreparedRevision string `json:"prepared_revision"`
	TargetReady      bool   `json:"target_ready"`
	Switched         bool   `json:"switched"`
	QuotaHandoff     bool   `json:"quota_handoff"`
}

// A verified release must match the live machine and its current credentials.
// A placement or the latest global catalog revision alone is not readiness.
const nodeReady = "SELECT 1 " + nodeReadyFrom

const nodeReadyFrom = `FROM proxy_endpoint_targets t
 JOIN assignments a ON a.id=t.assignment_id AND a.machine_id=t.assignment_id
 AND a.org_id=UNHEX('` + PlatformScopeID + `') AND a.resource_id=a.machine_id
 AND a.module=4 AND a.state='active' AND a.retired_at IS NULL AND a.active_rev=a.desired_rev
 JOIN singbox_controls c ON c.machine_id=a.id AND c.active_revision=a.active_rev
 AND c.revision=c.active_revision AND c.ready_until>UTC_TIMESTAMP(6)
 JOIN singbox_releases r ON r.machine_id=a.id AND r.revision=a.active_rev AND r.verified AND r.expires_at>UTC_TIMESTAMP(6)
 JOIN machines m ON m.id=a.id AND m.org_id=a.org_id AND m.lifecycle='online' AND JSON_CONTAINS(m.capabilities,'"singbox_v1"')
 AND (NOT r.requires_v114 OR JSON_CONTAINS(m.capabilities,'"singbox_v114"'))
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials k ON k.machine_id=m.id AND k.cert_digest=ms.cert_digest AND k.cert_digest=r.cert_digest
 AND k.auth_epoch=m.auth_epoch AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 WHERE t.ready_until>UTC_TIMESTAMP(6) AND t.weight>0`

func (s *Service) NodesPage(ctx context.Context, actor, machine, after string, limit int) ([]NodeRecord, error) {
	if machine != "" && !validID(machine) {
		return nil, ErrInvalid
	}
	tx, err := s.staffPage(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(n.id)),n.name,n.revision,LOWER(HEX(n.machine_id)),LOWER(HEX(n.endpoint_id)),
 e.catalog_revision,LOWER(HEX(e.service_id)),e.host,e.port,e.transport,p.listen_port,COALESCE(LOWER(HEX(p.tls_certificate_sha256)),''),
 p.weight,p.enabled,p.enabled AND EXISTS(`+nodeReady+` AND t.endpoint_id=n.endpoint_id AND t.assignment_id=n.machine_id),
 COALESCE(LOWER(HEX(x.source_machine_id)),''),COALESCE(LOWER(HEX(x.target_machine_id)),''),COALESCE(d.listen_port,0),
 COALESCE(x.prepared_revision,0),x.switched_at IS NOT NULL,x.quota_handoff_at IS NOT NULL,
 x.target_machine_id IS NOT NULL AND EXISTS(`+nodeReady+` AND t.endpoint_id=n.endpoint_id
 AND t.assignment_id=x.target_machine_id AND a.active_rev>=x.prepared_revision)
 FROM proxy_nodes n JOIN proxy_endpoint_placements p ON n.endpoint_id=p.endpoint_id AND n.machine_id=p.machine_id
 JOIN proxy_endpoints e ON e.id=n.endpoint_id JOIN proxy_services s ON s.id=e.service_id
 JOIN machines owner ON owner.id=n.machine_id AND owner.org_id=s.org_id
 LEFT JOIN proxy_node_migrations x ON x.node_id=n.id
 LEFT JOIN proxy_endpoint_placements d ON d.endpoint_id=n.endpoint_id AND d.machine_id=x.target_machine_id
 WHERE s.org_id=UNHEX(?) AND (?='' OR n.id>UNHEX(?))
 AND (?='' OR n.machine_id=UNHEX(?) OR x.source_machine_id=UNHEX(?) OR x.target_machine_id=UNHEX(?))
 ORDER BY n.id LIMIT ?`, PlatformScopeID, after, after, machine, machine, machine, machine, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]NodeRecord, 0, limit+1)
	index := map[string]int{}
	args := make([]any, 0, limit+1)
	for rows.Next() {
		var n NodeRecord
		var x NodeMigration
		if err = rows.Scan(&n.ID, &n.Name, &n.Revision, &n.MachineID, &n.EndpointID, &n.EndpointRevision,
			&n.ServiceID, &n.Host, &n.Port, &n.Transport, &n.ListenPort, &n.TLSCertificateSHA256, &n.Weight,
			&n.Enabled, &n.Ready, &x.Source, &x.Target, &x.ListenPort, &x.PreparedRevision, &x.Switched, &x.QuotaHandoff, &x.TargetReady); err != nil {
			return nil, err
		}
		if x.Source != "" {
			n.Migration = &x
		}
		n.Aliases = []NodeAlias{}
		index[n.ID] = len(items)
		args = append(args, mustDecode(n.ID))
		items = append(items, n)
	}
	if err = rows.Err(); err != nil || len(items) == 0 {
		return items, err
	}
	aliases, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(node_id)),host,port FROM proxy_node_aliases WHERE node_id IN (`+
		strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")+`) ORDER BY node_id,host,port`, args...)
	if err != nil {
		return nil, err
	}
	defer aliases.Close()
	for aliases.Next() {
		var id string
		var alias NodeAlias
		if err = aliases.Scan(&id, &alias.Host, &alias.Port); err != nil {
			return nil, err
		}
		n := &items[index[id]]
		n.Aliases = append(n.Aliases, alias)
	}
	return items, aliases.Err()
}

func checkNodePort(ctx context.Context, tx *sql.Tx, machine, transport string, port uint16) error {
	if err := machineresources.CheckPort(ctx, tx, machine, "127.0.0.1", transport, int(port), 4); err != nil {
		if !errors.Is(err, machineresources.ErrConflict) {
			return err
		}
		return ruleError("node_port_unavailable", "请核对机器角色、已有监听和端口预留", ErrConflict)
	}
	return nil
}

func checkAddressAlias(ctx context.Context, tx *sql.Tx, serviceID, host string, port uint16) error {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_node_aliases ax
 JOIN proxy_nodes n ON n.id=ax.node_id JOIN proxy_endpoints e ON e.id=n.endpoint_id
 WHERE e.service_id=UNHEX(?) AND LOWER(ax.host)=LOWER(?) AND ax.port=?)`, serviceID, host, port).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return ruleError("node_alias_exists", "该地址和端口已被同一服务下的订阅别名占用", ErrConflict)
	}
	return nil
}

type NodeEdit struct {
	Name             string      `json:"name"`
	EndpointRevision uint64      `json:"endpoint_revision,string"`
	Weight           uint32      `json:"weight"`
	ListenPort       uint16      `json:"listen_port"`
	Enabled          *bool       `json:"enabled"`
	Aliases          []NodeAlias `json:"aliases"`
}

type lockedNode struct {
	NodeRecord
	profile   policy.Profile
	options   []byte
	lifecycle string
	minReady  uint32
}

func lockNode(ctx context.Context, tx *sql.Tx, id string, revision uint64) (lockedNode, error) {
	var n lockedNode
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(n.id)),n.revision,LOWER(HEX(n.machine_id)),LOWER(HEX(n.endpoint_id)),
 e.catalog_revision,LOWER(HEX(e.service_id)),e.host,e.port,e.transport,p.listen_port,p.enabled,
 s.protocol,s.link_transport,s.security_mode,s.flow_key,s.client_options,m.lifecycle,s.min_ready
 FROM proxy_nodes n JOIN proxy_endpoint_placements p ON n.endpoint_id=p.endpoint_id AND n.machine_id=p.machine_id
 JOIN proxy_endpoints e ON e.id=n.endpoint_id JOIN proxy_services s ON s.id=e.service_id
 JOIN machines m ON m.id=n.machine_id AND m.org_id=s.org_id
 WHERE n.id=UNHEX(?) AND s.org_id=UNHEX(?) FOR UPDATE`, id, PlatformScopeID).
		Scan(&n.ID, &n.Revision, &n.MachineID, &n.EndpointID, &n.EndpointRevision, &n.ServiceID, &n.Host, &n.Port, &n.Transport,
			&n.ListenPort, &n.Enabled, &n.profile.Protocol, &n.profile.Transport, &n.profile.Security, &n.profile.Flow, &n.options, &n.lifecycle, &n.minReady)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	if err != nil {
		return n, err
	}
	if n.Revision != revision {
		return n, ErrPrecondition
	}
	if n.Revision == maxUint64() {
		return n, ErrConflict
	}
	return n, nil
}

func (n lockedNode) replaceAliases(ctx context.Context, tx *sql.Tx, aliases []NodeAlias) error {
	options, err := subscription.ParseServiceOptions(n.profile, n.options)
	if err != nil {
		return ErrInvalid
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_node_aliases WHERE node_id=UNHEX(?)", n.ID); err != nil {
		return err
	}
	for _, a := range aliases {
		if a.Port == 0 || !options.ValidForHost(a.Host) || !subscription.ValidEndpointHost(a.Host, n.profile.Security) {
			return ErrInvalid
		}
		if n.profile.Security == "tls" && options.ServerName == "" && !strings.EqualFold(n.Host, a.Host) {
			return ruleError("node_alias_tls_name", "TLS 别名使用其他域名时，需要协议服务显式配置证书对应的服务器名称", ErrConflict)
		}
		if err = checkAddressAlias(ctx, tx, n.ServiceID, a.Host, a.Port); err != nil {
			return err
		}
		var duplicate bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_endpoints
 WHERE service_id=UNHEX(?) AND LOWER(host)=LOWER(?) AND port=?)`, n.ServiceID, a.Host, a.Port).Scan(&duplicate); err != nil {
			return err
		}
		if duplicate {
			return ruleError("node_address_exists", "订阅别名与已有入口重复", ErrConflict)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO proxy_node_aliases(node_id,host,port) VALUES(UNHEX(?),?,?)", n.ID, a.Host, a.Port); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) UpdateNode(ctx context.Context, actor, key, id string, revision uint64, input NodeEdit) (string, error) {
	if !validID(id) || revision == 0 || !validName(input.Name, 96) || input.Weight < 1 || input.Weight > 1000 || input.Enabled == nil ||
		input.ListenPort < 1024 || len(input.Aliases) > 8 || input.Aliases == nil || input.EndpointRevision == 0 {
		return "", ErrInvalid
	}
	return s.writeResource(ctx, actor, key, "proxy.node.update", []any{id, revision, input}, func(tx *sql.Tx) (string, error) {
		n, err := lockNode(ctx, tx, id, revision)
		if err != nil {
			return "", err
		}
		if n.EndpointRevision != input.EndpointRevision {
			return "", ErrPrecondition
		}
		var migrating bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM proxy_node_migrations WHERE endpoint_id=UNHEX(?))", n.EndpointID).Scan(&migrating); err != nil {
			return "", err
		}
		if migrating {
			return "", ruleError("node_migrating", "迁移中的节点暂时不能编辑", ErrConflict)
		}
		changed := input.ListenPort != n.ListenPort || *input.Enabled != n.Enabled
		if changed && (*input.Enabled || input.ListenPort != n.ListenPort) {
			if n.lifecycle != "enrolled" && n.lifecycle != "online" && n.lifecycle != "unknown" {
				return "", ErrConflict
			}
			if err = checkNodePort(ctx, tx, n.MachineID, n.Transport, input.ListenPort); err != nil {
				return "", err
			}
		}
		if err = n.replaceAliases(ctx, tx, input.Aliases); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE proxy_endpoint_placements SET listen_port=?,weight=?,enabled=?,updated_at=UTC_TIMESTAMP(6)
 WHERE endpoint_id=UNHEX(?) AND machine_id=UNHEX(?)`, input.ListenPort, input.Weight, *input.Enabled, n.EndpointID, n.MachineID); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE proxy_nodes SET name=?,revision=revision+1 WHERE id=UNHEX(?)", input.Name, id); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE proxy_endpoint_targets SET weight=? WHERE endpoint_id=UNHEX(?) AND assignment_id=UNHEX(?)", input.Weight, n.EndpointID, n.MachineID); err != nil {
			return "", err
		}
		if changed {
			if *input.Enabled && !n.Enabled {
				if err = advanceNodeRights(ctx, tx, n.EndpointID); err != nil {
					return "", err
				}
			}
			err = refreshNode(ctx, tx, n.MachineID, n.EndpointID)
		}
		return id, err
	})
}

// A returning node can broaden an existing worker's endpoint set. This needs
// a fresh authorization generation but does not rotate customer credentials.
func advanceNodeRights(ctx context.Context, tx *sql.Tx, endpoint string) error {
	_, err := tx.ExecContext(ctx, `UPDATE entitlements e JOIN proxy_group_rights r ON r.entitlement_id=e.id
 JOIN proxy_group_members g ON g.group_id=r.group_id SET e.revision=e.revision+1 WHERE g.endpoint_id=UNHEX(?)`, endpoint)
	return err
}

// A worker cannot accept an empty snapshot. Stop renewing the final signed
// lease, withdraw readiness immediately and let its existing runtime expire.
// Historical release and metering identities are retained across reactivation.
func refreshNode(ctx context.Context, tx *sql.Tx, machine, endpoint string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM proxy_endpoint_targets WHERE endpoint_id=UNHEX(?) AND assignment_id=UNHEX(?)", endpoint, machine); err != nil {
		return err
	}
	var remaining bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM proxy_endpoint_placements WHERE machine_id=UNHEX(?) AND enabled)", machine).Scan(&remaining); err != nil {
		return err
	}
	if remaining {
		return proxycontrol.RefreshSubscriptionMachineTx(ctx, tx, mustDecode(machine))
	}
	for _, q := range []string{
		"DELETE FROM singbox_controls WHERE machine_id=UNHEX(?)",
		"UPDATE singbox_releases SET sealed_artifact=NULL WHERE machine_id=UNHEX(?) AND sealed_artifact IS NOT NULL",
		"UPDATE assignments SET state=IF(active_rev>0,'degraded','failed') WHERE id=UNHEX(?) AND module=4 AND retired_at IS NULL",
	} {
		if _, err := tx.ExecContext(ctx, q, machine); err != nil {
			return err
		}
	}
	return nil
}

// A newly created node has no inherited customer access. Only an explicit
// group and its current version can attach the new endpoint in this write.
func joinNodeGroup(ctx context.Context, tx *sql.Tx, group string, revision uint64, endpoint string) error {
	var current uint64
	err := tx.QueryRowContext(ctx, "SELECT revision FROM proxy_groups WHERE id=UNHEX(?) FOR UPDATE", group).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if current != revision {
		return ErrPrecondition
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM proxy_group_members WHERE group_id=UNHEX(?)", group).Scan(&count); err != nil {
		return err
	}
	if current == maxUint64() || count >= 128 {
		return ruleError("node_group_full", "每个线路组最多支持 128 个入口", ErrConflict)
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO proxy_group_members(id,group_id,endpoint_id) VALUES(UNHEX(?),UNHEX(?),UNHEX(?))", mustNewID(), group, endpoint); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE proxy_groups SET revision=revision+1 WHERE id=UNHEX(?)", group); err != nil {
		return err
	}
	return advanceNodeRights(ctx, tx, endpoint)
}
