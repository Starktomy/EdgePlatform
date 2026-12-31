package cdn

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"maps"
	"net/netip"
	"slices"
	"time"

	"edge.local/platform/apps/api/internal/routing"
)

func (s *Service) runDistributions(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for range 8 {
				processed, err := s.nextDistribution(ctx)
				if err != nil && ctx.Err() == nil {
					log.Print("CDN cluster roll-out deferred by database or worker availability")
				}
				if !processed || err != nil {
					break
				}
			}
		}
	}
}

func (s *Service) nextDistribution(ctx context.Context) (bool, error) {
	tx, err := s.begin(ctx, true)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var site string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(site_id)) FROM cdn_distributions
 WHERE next_check<=UTC_TIMESTAMP(6) ORDER BY next_check,site_id LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&site)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	r, err := loadRollout(ctx, tx, site, true)
	if err != nil {
		return false, err
	}
	// Roll back partially staged placement/snapshot changes before recording a
	// failure. The distribution row is held across this savepoint.
	if _, err = tx.ExecContext(ctx, "SAVEPOINT cluster_step"); err != nil {
		return false, err
	}
	current := r
	delay, err := s.advanceDistribution(ctx, tx, &r)
	if err != nil {
		if _, e := tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT cluster_step"); e != nil {
			return false, e
		}
		r = current
		var reason *RuleError
		r.Phase = "failed"
		delay = 0
		r.Detail = "发布未完成，请核对资源、监听和部署状态后重新预览"
		switch {
		case errors.As(err, &reason):
			r.Detail = reason.Detail
		case errors.Is(err, ErrDenied):
			r.Detail = "授权已失效，请由有权限的管理员重新确认"
		case errors.Is(err, ErrPrecondition):
			r.Detail = "站点、成员或资源已变更，请重新预览"
		}
	}
	var next any
	if delay > 0 {
		next = time.Now().UTC().Add(delay)
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_distributions SET phase=?,detail=?,next_check=?,await_machine=UNHEX(NULLIF(?,'')),
 await_revision=NULLIF(?,0),withdrawing=? WHERE site_id=UNHEX(?) AND revision=?`, r.Phase, r.Detail, next, r.AwaitMachine, r.AwaitRevision, r.withdrawing, site, r.Revision)
	if err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (s *Service) advanceDistribution(ctx context.Context, tx *sql.Tx, r *rollout) (time.Duration, error) {
	const retry = 5 * time.Second
	a := r.approval
	if err := authorizeStaff(ctx, tx, r.actor, false); err != nil {
		return 0, err
	}
	if r.AwaitMachine != "" {
		received, err := checkClusterReceipt(ctx, tx, *r)
		if err != nil {
			return 0, err
		}
		if !received {
			return retry, nil
		}
		r.AwaitMachine = ""
		r.AwaitRevision = 0
		if r.withdrawing {
			r.Phase = "confirmed"
			r.withdrawing = false
		}
	}
	p, err := distributionPlanTx(ctx, tx, a.SiteID, a.Input, true, &a)
	if err != nil {
		return 0, err
	}
	if p.SiteRevision != a.SiteRevision || !slices.Equal(p.Hosts, a.Hosts) || !maps.Equal(p.ClusterRevisions, a.ClusterRevisions) {
		return 0, ErrPrecondition
	}
	if len(p.Blockers) > 0 {
		r.Phase = "blocked"
		r.Detail = p.Blockers[0]
		return 20 * time.Second, nil
	}
	// Only an explicit preview can add or remove an existing source. An
	// automatic pass may add members within the pinned approval, never delete.
	var remove *DistributionTarget
	domains := map[string]bool{}
	ready := 0
	for i, t := range p.Targets {
		switch t.Action {
		case "add", "retry":
			if t.Action == "retry" && r.Phase == "active" {
				continue
			}
			if r.Phase == "confirmed" {
				return 0, ErrPrecondition
			}
			return s.issueClusterRelease(ctx, tx, r, t, false)
		case "remove":
			if !slices.ContainsFunc(a.Targets, func(x DistributionTarget) bool {
				return t.PlacementID == x.PlacementID && x.Action == "remove" && t.PlacementRev == x.PlacementRev && slices.Equal(t.Listeners, x.Listeners)
			}) {
				return 0, ErrPrecondition
			}
			remove = &p.Targets[i]
		case "keep":
			if t.Ready {
				ready++
				domains[t.Domain] = true
			}
		}
	}
	if ready < a.Input.MinReady || len(domains) < a.Input.MinDomains {
		r.Phase = "blocked"
		r.Detail = "等待足够的健康副本与独立故障域，原部署保持服务"
		return 15 * time.Second, nil
	}
	if err = ingressCovered(ctx, tx, p.Targets); err != nil {
		if !errors.Is(err, ErrConflict) {
			return 0, err
		}
		r.Phase = "blocked"
		r.Detail = "共享地址缺少完整宣告或健康服务证据，暂缓切换"
		return 15 * time.Second, nil
	}
	if r.Phase != "active" {
		for _, t := range p.Targets {
			if t.Action == "keep" {
				if err = persistSources(ctx, tx, t); err != nil {
					return 0, err
				}
			}
		}
	}
	if remove != nil {
		if r.Phase != "confirmed" {
			for _, t := range p.Targets {
				if t.Action != "remove" {
					continue
				}
				if _, err = tx.ExecContext(ctx, `UPDATE cdn_placements SET drain_since=COALESCE(drain_since,UTC_TIMESTAMP(6))
 WHERE id=UNHEX(?) AND manual_source=FALSE`, t.PlacementID); err != nil {
					return 0, err
				}
			}
			r.Phase = "draining"
			r.Detail = "已从自动调度中摘流，请等待 DNS 生效，并核实外部入口和存量连接已排空"
			return 0, nil
		}
		done, err := dnsDrainComplete(ctx, tx, a.SiteID)
		if err != nil {
			return 0, err
		}
		if !done {
			r.Detail = "等待 DNS 供应商同步和缓存 TTL 到期"
			return 15 * time.Second, nil
		}
		return s.issueClusterRelease(ctx, tx, r, *remove, true)
	}
	r.Phase = "active"
	r.Detail = ""
	if a.Input.AutoFill {
		return 30 * time.Second, nil
	}
	return 0, nil
}

func (s *Service) issueClusterRelease(ctx context.Context, tx *sql.Tx, r *rollout, t DistributionTarget, withdraw bool) (time.Duration, error) {
	published, err := s.publishClusterTarget(ctx, tx, *r, t, withdraw)
	if err != nil {
		return 0, err
	}
	r.AwaitMachine = t.MachineID
	r.AwaitRevision = published.Revision
	r.Phase = "publishing"
	r.Detail = "等待发布回执和健康探测"
	r.withdrawing = withdraw
	if withdraw {
		r.Phase = "withdrawing"
		r.Detail = "等待站点下线回执"
	}
	digest := clusterDigest([]any{r.approval.Digest, r.AwaitMachine, r.AwaitRevision, r.Phase})
	if err = recordAudit(ctx, tx, platformScopeID, r.actor, "cdn.distribution.release", r.approval.SiteID, digest[:]); err != nil {
		return 0, err
	}
	return 5 * time.Second, nil
}

func dnsDrainComplete(ctx context.Context, tx *sql.Tx, site string) (bool, error) {
	var ready bool
	err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM cdn_placements p
 JOIN domain_claims d ON d.site_id=p.site_id JOIN cdn_steering_policies sp ON sp.claim_id=d.id
 WHERE p.site_id=UNHEX(?) AND p.drain_since IS NOT NULL AND d.released_at IS NULL AND
 (sp.deleting OR sp.state NOT IN ('active','degraded') OR sp.desired_digest IS NULL OR sp.checked_at IS NULL OR sp.checked_at<=p.drain_since
 OR sp.applied_at IS NULL OR GREATEST(sp.applied_at,p.drain_since)+INTERVAL sp.ttl_seconds SECOND>UTC_TIMESTAMP(6)))`, site).Scan(&ready)
	return ready, err
}

// A deployment may prepare a new VIP before BGP is enabled. Do not declare
// it active, expose DNS or retire an old backend until every ingress agrees.
func ingressCovered(ctx context.Context, tx *sql.Tx, targets []DistributionTarget) error {
	lookup, err := routing.NewVIPLookup(ctx, tx)
	if err != nil {
		return err
	}
	byIP := map[netip.Addr]map[string]bool{}
	for _, t := range targets {
		if t.Action == "skip" {
			continue
		}
		for _, v := range t.Listeners {
			ip := parseListener(v).Addr()
			if byIP[ip] == nil {
				byIP[ip] = map[string]bool{}
			}
			byIP[ip][t.MachineID] = t.Ready && t.Action != "remove"
		}
	}
	for ip, owners := range byIP {
		expected, err := lookup(ip)
		if errors.Is(err, routing.ErrConflict) || err == nil && len(expected) == 0 && len(owners) > 1 {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		for _, machine := range expected {
			if !owners[machine] {
				return ErrConflict
			}
		}
	}
	return nil
}
