package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const (
	fleetOrg            = "00000000000000000000000000000001"
	fleetPool           = "00000000000000000000000000000002"
	maxClusterMembers   = 64
	maxClusterSelection = 16
)

type ClusterMember struct {
	MachineID string   `json:"machine_id"`
	Listeners []string `json:"listeners"`
	Weight    uint32   `json:"weight"`
	Priority  uint16   `json:"priority"`
	SiteLimit uint16   `json:"site_limit"`
	Enabled   bool     `json:"enabled"`
	Drain     bool     `json:"drain"`
}

type Cluster struct {
	Pool
	Revision  string          `json:"revision"`
	SiteCount int             `json:"site_count"`
	Members   []ClusterMember `json:"members"`
}

func normalizeListeners(values []string) ([]string, error) {
	if len(values) < 1 || len(values) > 8 {
		return nil, ErrInvalid
	}
	result := make([]string, len(values))
	var port uint16
	for i, value := range values {
		addr, err := parseReleaseInput(ReleaseInput{Listen: value, ExpiresInSeconds: 600})
		if err != nil || port != 0 && port != addr.Port() || !addr.Addr().IsValid() {
			return nil, ruleError("invalid_cluster_listener", "请填写有效的 IP:端口，多入口必须使用相同端口", ErrConflict)
		}
		port = addr.Port()
		result[i] = addr.String()
	}
	slices.Sort(result)
	if len(slices.Compact(result)) != len(result) {
		return nil, ErrInvalid
	}
	return result, nil
}

func normalizeMembers(input []ClusterMember) ([]ClusterMember, error) {
	if input == nil || len(input) > maxClusterMembers {
		return nil, ErrInvalid
	}
	members := slices.Clone(input)
	slices.SortFunc(members, func(a, b ClusterMember) int { return strings.Compare(a.MachineID, b.MachineID) })
	for i, m := range members {
		if !validID(m.MachineID) || i > 0 && members[i-1].MachineID == m.MachineID || m.Weight < 1 || m.Weight > 1000 ||
			m.Priority < 1 || m.Priority > 1000 || m.SiteLimit < 1 || m.SiteLimit > maxPlanSites {
			return nil, ErrInvalid
		}
		listeners, err := normalizeListeners(m.Listeners)
		if err != nil {
			return nil, err
		}
		members[i].Listeners = listeners
	}
	return members, nil
}

func clusterTx(ctx context.Context, tx *sql.Tx, id string, lock bool) (Cluster, string, error) {
	var c Cluster
	var org string
	query := `SELECT LOWER(HEX(p.id)),p.name,p.region,COALESCE(c.revision,0),COALESCE(LOWER(HEX(c.org_id)),''),
 (SELECT COUNT(*) FROM cdn_distribution_pools d WHERE d.pool_id=p.id)
 FROM machine_pools p LEFT JOIN cdn_clusters c ON c.pool_id=p.id
 WHERE p.id=UNHEX(?) AND JSON_LENGTH(p.allowed_modules)=1 AND JSON_CONTAINS(p.allowed_modules,'"cdn"')`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&c.ID, &c.Name, &c.Region, &c.Revision, &org, &c.SiteCount)
	if errors.Is(err, sql.ErrNoRows) || id == fleetPool {
		return c, "", ErrNotFound
	}
	if err != nil {
		return c, "", err
	}
	c.Members = []ClusterMember{}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.machine_id)),m.weight,m.drain,x.enabled,x.listeners,x.priority,x.site_limit
 FROM pool_members m JOIN cdn_cluster_members x ON x.member_id=m.id WHERE m.pool_id=UNHEX(?) ORDER BY m.machine_id`, id)
	if err != nil {
		return c, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var m ClusterMember
		var raw []byte
		if err = rows.Scan(&m.MachineID, &m.Weight, &m.Drain, &m.Enabled, &raw, &m.Priority, &m.SiteLimit); err != nil {
			return c, "", err
		}
		if json.Unmarshal(raw, &m.Listeners) != nil {
			return c, "", ErrConflict
		}
		c.Members = append(c.Members, m)
	}
	return c, org, rows.Err()
}

func (s *Service) ClustersPage(ctx context.Context, actor, after string, limit int) ([]Cluster, error) {
	if !validID(actor) || after != "" && !validID(after) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM machine_pools
 WHERE JSON_LENGTH(allowed_modules)=1 AND JSON_CONTAINS(allowed_modules,'"cdn"') AND id<>UNHEX(?)
 AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, fleetPool, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	out := make([]Cluster, 0, len(ids))
	for _, id := range ids {
		c, _, err := clusterTx(ctx, tx, id, false)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func clusterDigest(v any) [32]byte {
	raw, _ := json.Marshal(v)
	return sha256.Sum256(raw)
}

func (s *Service) PutCluster(ctx context.Context, actor, pool, key, ifMatch string, input []ClusterMember) (Cluster, error) {
	if !validID(pool) || !validKey(key) || ifMatch == "*" {
		return Cluster{}, ErrInvalid
	}
	members, err := normalizeMembers(input)
	if err != nil {
		return Cluster{}, err
	}
	const action = "cdn.cluster.update"
	digest := clusterDigest([]any{action, pool, ifMatch, members})
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Cluster{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return Cluster{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return Cluster{}, err
	}
	found, prior, err := idempotency(ctx, tx, actor, pool, action, key, digest, true)
	if err != nil {
		return Cluster{}, err
	}
	current, org, err := clusterTx(ctx, tx, pool, true)
	if err != nil {
		return Cluster{}, err
	}
	if found {
		if current.Revision != string(prior) {
			return Cluster{}, ErrConflict
		}
		return current, nil
	}
	rev, err := strconv.ParseUint(current.Revision, 10, 64)
	if err != nil || !validIfMatch(ifMatch, rev) {
		return Cluster{}, ErrPrecondition
	}
	if rev == 0 && len(members) == 0 {
		return Cluster{}, ErrInvalid
	}
	// Refuse to adopt or discard pre-existing non-CDN membership.
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM pool_members WHERE pool_id=UNHEX(?) FOR UPDATE", pool).Scan(&count); err != nil {
		return Cluster{}, err
	}
	if count != len(current.Members) {
		return Cluster{}, ruleError("pool_in_use", "资源池已有其他用途，请创建独立的 CDN 资源池", ErrConflict)
	}
	for _, m := range members {
		var owner, life string
		var capable bool
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(org_id)),lifecycle,JSON_CONTAINS(capabilities,'"cdn_https_v1"')
 FROM machines WHERE id=UNHEX(?) FOR UPDATE`, m.MachineID).Scan(&owner, &life, &capable)
		if errors.Is(err, sql.ErrNoRows) {
			return Cluster{}, ErrNotFound
		}
		if err != nil {
			return Cluster{}, err
		}
		if org != "" && owner != org {
			return Cluster{}, ErrDenied
		}
		org = owner
		if (!capable || life == "revoked") && m.Enabled && !m.Drain {
			return Cluster{}, ruleError("machine_unavailable", "请移除已撤销或缺少 CDN 能力的成员，或将其停用", ErrConflict)
		}
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO cdn_clusters(pool_id,org_id,revision) VALUES(UNHEX(?),UNHEX(?),1)
 ON DUPLICATE KEY UPDATE revision=revision+1`, pool, org); err != nil {
		return Cluster{}, err
	}
	for _, old := range current.Members {
		if !slices.ContainsFunc(members, func(m ClusterMember) bool { return m.MachineID == old.MachineID }) {
			if _, err = tx.ExecContext(ctx, "DELETE FROM pool_members WHERE machine_id=UNHEX(?) AND pool_id=UNHEX(?)", old.MachineID, pool); err != nil {
				return Cluster{}, err
			}
		}
	}
	for _, m := range members {
		id, err := newID()
		if err != nil {
			return Cluster{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO pool_members(id,machine_id,pool_id,weight,drain)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?) ON DUPLICATE KEY UPDATE weight=VALUES(weight),drain=VALUES(drain)`, id, m.MachineID, pool, m.Weight, m.Drain); err != nil {
			return Cluster{}, err
		}
		raw, _ := json.Marshal(m.Listeners)
		if _, err = tx.ExecContext(ctx, `INSERT INTO cdn_cluster_members(member_id,enabled,listeners,priority,site_limit)
 SELECT id,?,?,?,? FROM pool_members WHERE machine_id=UNHEX(?) AND pool_id=UNHEX(?)
 ON DUPLICATE KEY UPDATE enabled=VALUES(enabled),listeners=VALUES(listeners),priority=VALUES(priority),site_limit=VALUES(site_limit)`,
			m.Enabled, raw, m.Priority, m.SiteLimit, m.MachineID, pool); err != nil {
			return Cluster{}, err
		}
	}
	current.Revision = strconv.FormatUint(rev+1, 10)
	current.Members = members
	if err = saveIdempotency(ctx, tx, actor, pool, action, key, digest, []byte(current.Revision)); err != nil {
		return Cluster{}, err
	}
	if err = recordAudit(ctx, tx, org, actor, action, pool, digest[:]); err != nil {
		return Cluster{}, err
	}
	return current, tx.Commit()
}

func parseListener(value string) netip.AddrPort {
	addr, _ := netip.ParseAddrPort(value)
	return addr
}
