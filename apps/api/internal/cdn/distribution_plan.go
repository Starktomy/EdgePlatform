package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// A confirmation covers the site revision and verified domains, selected
// membership revisions and every possible machine including standbys.
type DistributionInput struct {
	Pools                 []string `json:"pools"`
	CertificateSHA256     string   `json:"certificate_sha256"`
	PublicCacheTTLSeconds uint32   `json:"public_cache_ttl_seconds"`
	DeniedPaths           []string `json:"denied_paths"`
	MinReady              int      `json:"min_ready"`
	MinDomains            int      `json:"min_domains"`
	AutoFill              bool     `json:"auto_fill"`
	Adopt                 []string `json:"adopt"`
}

type DistributionTarget struct {
	MachineID    string   `json:"machine_id"`
	Name         string   `json:"name"`
	Domain       string   `json:"fault_domain"`
	PlacementID  string   `json:"placement_id,omitempty"`
	PlacementRev string   `json:"placement_revision,omitempty"`
	Sources      []string `json:"sources"`
	Listeners    []string `json:"listeners"`
	Manual       bool     `json:"manual"`
	Ready        bool     `json:"ready"`
	Action       string   `json:"action"`
	Detail       string   `json:"detail,omitempty"`
}

type DistributionPlan struct {
	Digest           string               `json:"digest"`
	SiteID           string               `json:"site_id"`
	SiteRevision     string               `json:"site_revision"`
	PolicyRevision   string               `json:"policy_revision"`
	ClusterRevisions map[string]string    `json:"cluster_revisions"`
	Hosts            []string             `json:"hosts"`
	Targets          []DistributionTarget `json:"targets"`
	Blockers         []string             `json:"blockers"`
	Replicas         int                  `json:"replicas"`
	FaultDomains     int                  `json:"fault_domains"`
}

type distributionMachine struct {
	DistributionTarget
	owner                                   string
	live, multi, draining, failed, deployed bool
	count                                   int
}

func normalizeDistribution(v DistributionInput) (DistributionInput, error) {
	if len(v.Pools) > maxClusterSelection || v.MinReady < 1 || v.MinReady > maxSiteReplicas || v.MinDomains < 1 || v.MinDomains > v.MinReady ||
		len(v.Adopt) > maxSiteReplicas || v.PublicCacheTTLSeconds > 3600 {
		return v, ErrInvalid
	}
	for _, ids := range [][]string{v.Pools, v.Adopt} {
		slices.Sort(ids)
		for i, id := range ids {
			if !validID(id) || i > 0 && ids[i-1] == id {
				return v, ErrInvalid
			}
		}
	}
	var err error
	v.DeniedPaths, err = normalizeDeniedPaths(v.DeniedPaths)
	if err != nil {
		return v, err
	}
	if len(v.Pools) > 0 {
		v.CertificateSHA256, err = normalizeSHA256(v.CertificateSHA256)
	}
	return v, err
}

func machineForDistribution(ctx context.Context, tx *sql.Tx, id, site string, lock bool) (distributionMachine, error) {
	m := distributionMachine{DistributionTarget: DistributionTarget{MachineID: id, Sources: []string{}, Listeners: []string{}}}
	if lock {
		if _, _, err := lockMachine(ctx, tx, id); err != nil {
			return m, err
		}
	}
	err := tx.QueryRowContext(ctx, `SELECT m.name,m.fault_domain,LOWER(HEX(m.org_id)),
 COALESCE(m.lifecycle='online' AND NOT EXISTS(SELECT 1 FROM machine_resource_policies mp WHERE mp.machine_id=m.id AND NOT mp.allow_cdn) AND JSON_CONTAINS(m.capabilities,'"cdn_https_v1"')
 AND w.reachable=TRUE AND w.updated_at>UTC_TIMESTAMP(6)-INTERVAL 2 MINUTE
 AND w.last_probe_unix_ms BETWEEN UNIX_TIMESTAMP(UTC_TIMESTAMP(3)-INTERVAL 2 MINUTE)*1000
 AND UNIX_TIMESTAMP(UTC_TIMESTAMP(3)+INTERVAL 10 SECOND)*1000
 AND ms.machine_id IS NOT NULL AND mc.machine_id IS NOT NULL,FALSE),
 COALESCE(JSON_CONTAINS(w.features,'"cdn_multi_listener"'),FALSE),
 (SELECT COUNT(*) FROM cdn_placements cp WHERE cp.machine_id=m.id),
 IFNULL(LOWER(HEX(p.id)),''),COALESCE(p.revision,0),COALESCE(p.manual_source,FALSE),p.drain_since IS NOT NULL,
 rs.site_id IS NOT NULL,
 COALESCE(r.verified AND r.expires_at>UTC_TIMESTAMP(6) AND (rs.serve_until IS NULL OR rs.serve_until>UTC_TIMESTAMP(6))
 AND rs.site_id IS NOT NULL AND a.state='active' AND w.ready=TRUE AND w.active_digest=a.active_digest
 AND a.id=w.active_assignment_id AND w.active_revision=a.active_rev AND w.active_resource_id=a.resource_id,FALSE),
 COALESCE(desired.verified=FALSE OR desired.error_code<>'' OR desired.expires_at<=UTC_TIMESTAMP(6),FALSE)
 FROM machines m
 LEFT JOIN machine_worker_health w ON w.machine_id=m.id AND w.module=3
 LEFT JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 LEFT JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest AND mc.auth_epoch=m.auth_epoch
 AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)
 LEFT JOIN cdn_placements p ON p.machine_id=m.id AND p.site_id=UNHEX(?)
 LEFT JOIN assignments a ON a.machine_id=m.id AND a.module=3 AND a.retired_at IS NULL
 LEFT JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.active_rev
 LEFT JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 LEFT JOIN cdn_releases desired ON desired.assignment_id=a.id AND desired.revision=a.desired_rev
 WHERE m.id=UNHEX(?)`, site, id).Scan(&m.Name, &m.Domain, &m.owner, &m.live, &m.multi, &m.count, &m.PlacementID, &m.PlacementRev, &m.Manual, &m.draining, &m.deployed, &m.Ready, &m.failed)
	// Service health remains observable while a replica is out of rotation.
	// A new approval may cancel its drain before any withdrawal is issued.
	m.Ready = m.Ready && m.live
	return m, err
}

type candidate struct {
	distributionMachine
	priority uint16
	weight   uint32
	active   bool
}

func distributionPlanTx(ctx context.Context, tx *sql.Tx, site string, input DistributionInput, lock bool, prior *clusterApproval) (DistributionPlan, error) {
	p := DistributionPlan{SiteID: site, PolicyRevision: "0", Targets: []DistributionTarget{}, Blockers: []string{}, ClusterRevisions: map[string]string{}}
	var org string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(pr.org_id)),COALESCE(d.revision,0) FROM cdn_sites s JOIN projects pr ON pr.id=s.project_id
 LEFT JOIN cdn_distributions d ON d.site_id=s.id WHERE s.id=UNHEX(?)`, site).Scan(&org, &p.PolicyRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	selected := map[string]Cluster{}
	ids, err := placementMachineIDsTx(ctx, tx, site, false)
	if err != nil {
		return p, err
	}
	for _, pool := range input.Pools {
		c, owner, err := clusterTx(ctx, tx, pool, lock)
		if err != nil {
			return p, err
		}
		if c.Revision == "0" {
			return p, ErrNotFound
		}
		if owner != org && owner != fleetOrg {
			return p, ErrDenied
		}
		p.ClusterRevisions[pool] = c.Revision
		selected[pool] = c
		for _, m := range c.Members {
			ids = append(ids, m.MachineID)
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > maxClusterMembers {
		return p, ruleError("too_many_candidates", "每个站点最多评估 64 台候选机器", ErrConflict)
	}
	var candidates []candidate
	for _, id := range ids {
		m, err := machineForDistribution(ctx, tx, id, site, lock)
		if err != nil {
			return p, err
		}
		c := candidate{distributionMachine: m, priority: 1001}
		existing := m.PlacementID != ""
		if existing {
			c.Listeners, err = currentListeners(ctx, tx, id)
			if err != nil {
				return p, err
			}
		}
		for _, pool := range input.Pools {
			for _, member := range selected[pool].Members {
				if member.MachineID != id || !member.Enabled || member.Drain {
					continue
				}
				if m.owner != org && m.owner != fleetOrg {
					return p, ErrDenied
				}
				if !existing && m.count >= int(member.SiteLimit) {
					c.Detail = "已达站点容量上限"
					continue
				}
				if len(c.Listeners) > 0 && !slices.Equal(c.Listeners, member.Listeners) {
					p.Blockers = append(p.Blockers, m.Name+" 的多个来源要求不同的监听集合")
				}
				c.Listeners = member.Listeners
				c.Sources = append(c.Sources, pool)
				c.priority = min(c.priority, member.Priority)
				c.weight = max(c.weight, member.Weight)
			}
		}
		if len(c.Sources) > 0 && len(c.Listeners) > 1 && !m.multi && m.live {
			p.Blockers = append(p.Blockers, c.Name+" 未启用多监听工作进程")
		}
		if !existing && len(c.Sources) > 0 && m.count > 0 {
			values, err := currentListeners(ctx, tx, id)
			if err != nil {
				return p, err
			}
			if !slices.Equal(values, c.Listeners) {
				p.Blockers = append(p.Blockers, c.Name+" 与已部署站点的监听不一致")
			}
		}
		if slices.Contains(input.Adopt, id) && prior == nil && (!existing || !m.Manual || len(c.Sources) == 0) {
			p.Blockers = append(p.Blockers, c.Name+" 不符合接管条件")
		}
		if slices.Contains(input.Adopt, id) {
			c.Manual = false
		}
		switch {
		case existing && !c.Manual && len(c.Sources) == 0:
			c.Action = "remove"
			if m.draining {
				c.Ready = false
			}
		case existing:
			c.Action = "keep"
			if m.draining {
				c.Detail = "重新启用并取消排空"
			}
			if !m.live {
				c.Detail = "保留现有部署，当前不可调度"
			}
			if m.live && !m.deployed && !m.Manual && m.failed {
				c.Action = "retry"
			}
		case len(c.Sources) == 0:
			c.Action = "skip"
			if c.Detail == "" {
				c.Detail = "已停用或成员排空"
			}
		case !m.live:
			c.Action = "skip"
			c.Detail = "未在线、整机维护或缺少新鲜工作进程报告"
		default:
			c.Action = "add"
		}
		candidates = append(candidates, c)
	}
	if lock {
		var exists int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) FOR UPDATE`, site).Scan(&exists); err != nil {
			return p, err
		}
		actual, err := placementMachineIDsTx(ctx, tx, site, true)
		if err != nil {
			return p, err
		}
		var placed []string
		for _, c := range candidates {
			if c.PlacementID != "" {
				placed = append(placed, c.MachineID)
			}
		}
		if !slices.Equal(actual, placed) {
			return p, ErrConflict
		}
	}
	for _, id := range input.Adopt {
		if !slices.Contains(ids, id) {
			return p, ErrInvalid
		}
	}
	current, err := loadSiteTx(ctx, tx, site)
	if err != nil {
		return p, err
	}
	p.SiteRevision = current.Revision
	p.Hosts = sortedVerifiedDomains(current.Domains)
	if !current.Enabled || len(p.Hosts) == 0 || len(current.Origins) == 0 {
		p.Blockers = append(p.Blockers, "站点需启用、验证域名并配置源站")
	}
	if len(input.Pools) > 0 {
		ok, err := eligibleCertificateTx(ctx, tx, site, input.CertificateSHA256)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return p, err
		}
		if !ok {
			p.Blockers = append(p.Blockers, "站点证书未登记、未授权或已过期")
		}
	}
	selectCandidates(&p, candidates, input, prior)
	digest := clusterDigest([]any{"cdn.distribution.v1", p, input})
	p.Digest = hex.EncodeToString(digest[:])
	return p, nil
}

func selectCandidates(p *DistributionPlan, candidates []candidate, input DistributionInput, prior *clusterApproval) {
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.priority != b.priority {
			return int(a.priority) - int(b.priority)
		}
		if a.weight != b.weight {
			return int(b.weight) - int(a.weight)
		}
		return strings.Compare(a.MachineID, b.MachineID)
	})
	domains := map[string]bool{}
	possible, existing, adding := 0, 0, 0
	for i := range candidates {
		c := &candidates[i]
		if c.PlacementID != "" {
			existing++
		}
		if prior != nil && (c.Action == "add" || c.Action == "retry") && !prior.canPublish(c.DistributionTarget) {
			if c.Action == "add" {
				c.Action, c.Detail = "skip", "新增机器需要重新确认"
			} else {
				c.Action, c.Detail = "keep", "重试发布需要重新确认"
			}
		}
		if c.Action == "keep" || c.Action == "retry" || c.Action == "add" && c.priority == 1 {
			c.active = true
			if c.Ready || c.Action == "add" || c.Action == "retry" {
				domains[c.Domain] = true
				possible++
			}
		}
	}
	// Prefer independent fault domains before using redundant standby capacity.
	for _, independent := range []bool{true, false} {
		for i := range candidates {
			c := &candidates[i]
			if c.active || c.Action != "add" || independent && domains[c.Domain] {
				continue
			}
			if possible >= input.MinReady && len(domains) >= input.MinDomains {
				break
			}
			c.active = true
			possible++
			domains[c.Domain] = true
		}
	}
	for i := range candidates {
		c := &candidates[i]
		if c.Action == "add" && !c.active {
			c.Action = "skip"
			c.Detail = "备用成员，仅在覆盖不足时补位"
		}
		if c.active {
			p.Replicas++
		}
		if c.Action == "add" {
			adding++
		}
		p.Targets = append(p.Targets, c.DistributionTarget)
	}
	p.FaultDomains = len(domains)
	if existing+adding > maxSiteReplicas {
		p.Blockers = append(p.Blockers, "滚动发布期间会超过 "+strconv.Itoa(maxSiteReplicas)+" 份副本上限")
	}
	if possible < input.MinReady || len(domains) < input.MinDomains {
		p.Blockers = append(p.Blockers, "可就绪副本或独立故障域不足")
	}
}
