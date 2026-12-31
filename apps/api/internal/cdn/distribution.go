package cdn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
)

type clusterApproval struct {
	Input DistributionInput `json:"input"`
	DistributionPlan
}

func (a clusterApproval) canPublish(target DistributionTarget) bool {
	for _, t := range a.Targets {
		if target.MachineID != t.MachineID {
			continue
		}
		if t.Domain != target.Domain || len(t.Sources) == 0 || !slices.Equal(t.Sources, target.Sources) || !slices.Equal(t.Listeners, target.Listeners) {
			return false
		}
		if target.Action == "retry" {
			return t.Action == "retry" && t.PlacementID == target.PlacementID && t.PlacementRev == target.PlacementRev
		}
		return t.Action == "add" || a.Input.AutoFill && t.Action == "skip"
	}
	return false
}

type Distribution struct {
	Revision      string               `json:"revision"`
	Phase         string               `json:"phase"`
	Detail        string               `json:"detail"`
	Input         DistributionInput    `json:"input"`
	Targets       []DistributionTarget `json:"targets"`
	AwaitMachine  string               `json:"await_machine,omitempty"`
	AwaitRevision uint64               `json:"await_revision,omitempty"`
}

type rollout struct {
	Distribution
	approval    clusterApproval
	actor       string
	withdrawing bool
}

func loadRollout(ctx context.Context, tx *sql.Tx, site string, lock bool) (rollout, error) {
	r := rollout{}
	var raw []byte
	query := `SELECT revision,phase,detail,approval,LOWER(HEX(actor_id)),COALESCE(LOWER(HEX(await_machine)),''),COALESCE(await_revision,0),withdrawing
 FROM cdn_distributions WHERE site_id=UNHEX(?)`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, site).Scan(&r.Revision, &r.Phase, &r.Detail, &raw, &r.actor, &r.AwaitMachine, &r.AwaitRevision, &r.withdrawing)
	if errors.Is(err, sql.ErrNoRows) {
		r.Phase = "unconfigured"
		r.Revision = "0"
		r.Input = DistributionInput{MinReady: 1, MinDomains: 1, Pools: []string{}, Adopt: []string{}, DeniedPaths: []string{}}
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if json.Unmarshal(raw, &r.approval) != nil || r.approval.SiteID != site {
		return r, ErrConflict
	}
	r.Input = r.approval.Input
	r.Input.Adopt = []string{}
	return r, nil
}

func distributionView(ctx context.Context, tx *sql.Tx, site string, r rollout) (Distribution, error) {
	var changed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM cdn_distribution_pools p JOIN cdn_clusters c ON c.pool_id=p.pool_id
 WHERE p.site_id=s.id AND c.revision<>p.cluster_revision) FROM cdn_sites s WHERE s.id=UNHEX(?)`, site).Scan(&changed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Distribution{}, ErrNotFound
		}
		return Distribution{}, err
	}
	if changed && r.Phase == "active" {
		r.Detail = "集群成员已变更，当前部署仍使用已确认的版本。请重新预览部署差异。"
	}
	ids, err := placementMachineIDsTx(ctx, tx, site, false)
	if err != nil {
		return Distribution{}, err
	}
	r.Targets = []DistributionTarget{}
	for _, id := range ids {
		m, err := machineForDistribution(ctx, tx, id, site, false)
		if err != nil {
			return Distribution{}, err
		}
		m.Action = "keep"
		if m.draining {
			m.Action = "drain"
			m.Ready = false
		}
		if m.failed {
			m.Detail = "最近发布失败或过期"
		}
		m.Listeners, err = currentListeners(ctx, tx, id)
		if err != nil {
			return Distribution{}, err
		}
		rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(pool_id)) FROM cdn_placement_clusters WHERE placement_id=UNHEX(?) ORDER BY pool_id`, m.PlacementID)
		if err != nil {
			return Distribution{}, err
		}
		for rows.Next() {
			var source string
			if err = rows.Scan(&source); err != nil {
				rows.Close()
				return Distribution{}, err
			}
			m.Sources = append(m.Sources, source)
		}
		if err = rows.Close(); err != nil {
			return Distribution{}, err
		}
		r.Targets = append(r.Targets, m.DistributionTarget)
	}
	return r.Distribution, nil
}

func (s *Service) Distribution(ctx context.Context, actor, site string) (Distribution, error) {
	if !validID(site) {
		return Distribution{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Distribution{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return Distribution{}, err
	}
	r, err := loadRollout(ctx, tx, site, false)
	if err != nil {
		return Distribution{}, err
	}
	return distributionView(ctx, tx, site, r)
}

func (s *Service) PreviewDistribution(ctx context.Context, actor, site string, v DistributionInput) (DistributionPlan, error) {
	if !validID(site) {
		return DistributionPlan{}, ErrInvalid
	}
	input, err := normalizeDistribution(v)
	if err != nil {
		return DistributionPlan{}, err
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return DistributionPlan{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return DistributionPlan{}, err
	}
	return distributionPlanTx(ctx, tx, site, input, false, nil)
}

func (s *Service) ApplyDistribution(ctx context.Context, actor, site, key, expected string, v DistributionInput) (Distribution, error) {
	if !validID(site) || !validKey(key) || len(expected) != 64 {
		return Distribution{}, ErrInvalid
	}
	input, err := normalizeDistribution(v)
	if err != nil {
		return Distribution{}, err
	}
	const action = "cdn.distribution.apply"
	digest := clusterDigest([]any{action, site, input, expected})
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Distribution{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return Distribution{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return Distribution{}, err
	}
	found, prior, err := idempotency(ctx, tx, actor, site, action, key, digest, true)
	if err != nil {
		return Distribution{}, err
	}
	current, err := loadRollout(ctx, tx, site, true)
	if err != nil {
		return Distribution{}, err
	}
	if found {
		if current.Revision != string(prior) {
			return Distribution{}, ErrConflict
		}
		return distributionView(ctx, tx, site, current)
	}
	if current.AwaitMachine != "" && current.Phase != "failed" {
		return Distribution{}, ruleError("cluster_busy", "上一批发布正在等待机器回执", ErrConflict)
	}
	plan, err := distributionPlanTx(ctx, tx, site, input, true, nil)
	if err != nil {
		return Distribution{}, err
	}
	if plan.Digest != expected || current.Revision != plan.PolicyRevision {
		return Distribution{}, ErrPrecondition
	}
	if len(plan.Blockers) > 0 {
		return Distribution{}, ruleError("cluster_blocked", plan.Blockers[0], ErrConflict)
	}
	// When the row did not exist, another planner could have created it while
	// waiting for machine/site locks. Use a fenced insert, not an upsert.
	raw, err := json.Marshal(clusterApproval{Input: input, DistributionPlan: plan})
	if err != nil {
		return Distribution{}, err
	}
	if current.Revision == "0" {
		_, err = tx.ExecContext(ctx, `INSERT INTO cdn_distributions(site_id,revision,actor_id,approval,phase,next_check)
 VALUES(UNHEX(?),1,UNHEX(?),?,'queued',UTC_TIMESTAMP(6))`, site, actor, raw)
		if isDuplicate(err) {
			return Distribution{}, ErrPrecondition
		}
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE cdn_distributions SET revision=revision+1,actor_id=UNHEX(?),approval=?,phase='queued',
 next_check=UTC_TIMESTAMP(6),await_machine=NULL,await_revision=NULL,withdrawing=FALSE,detail='' WHERE site_id=UNHEX(?)`, actor, raw, site)
	}
	if err != nil {
		return Distribution{}, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM cdn_distribution_pools WHERE site_id=UNHEX(?)`, site); err != nil {
		return Distribution{}, err
	}
	for _, id := range input.Pools {
		if _, err = tx.ExecContext(ctx, `INSERT INTO cdn_distribution_pools(site_id,pool_id,cluster_revision) VALUES(UNHEX(?),UNHEX(?),?)`, site, id, plan.ClusterRevisions[id]); err != nil {
			return Distribution{}, err
		}
	}
	result, err := loadRollout(ctx, tx, site, false)
	if err != nil {
		return Distribution{}, err
	}
	if err = saveIdempotency(ctx, tx, actor, site, action, key, digest, []byte(result.Revision)); err != nil {
		return Distribution{}, err
	}
	if err = recordAudit(ctx, tx, platformScopeID, actor, action, site, digest[:]); err != nil {
		return Distribution{}, err
	}
	view, err := distributionView(ctx, tx, site, result)
	if err != nil {
		return Distribution{}, err
	}
	return view, tx.Commit()
}

// The operator confirms that external traffic and long-lived connections have
// drained. Managed DNS is checked separately and cannot be bypassed here.
func (s *Service) ConfirmDistributionDrain(ctx context.Context, actor, site, key, revision string) (Distribution, error) {
	if !validID(site) || !validKey(key) {
		return Distribution{}, ErrInvalid
	}
	if _, err := strconv.ParseUint(revision, 10, 64); err != nil {
		return Distribution{}, ErrInvalid
	}
	const action = "cdn.distribution.drain"
	digest := clusterDigest([]any{action, site, revision})
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Distribution{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return Distribution{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return Distribution{}, err
	}
	found, _, err := idempotency(ctx, tx, actor, site, action, key, digest, true)
	if err != nil {
		return Distribution{}, err
	}
	r, err := loadRollout(ctx, tx, site, true)
	if err != nil {
		return Distribution{}, err
	}
	if revision != r.Revision {
		return Distribution{}, ErrPrecondition
	}
	if !found {
		if r.Phase != "draining" {
			return Distribution{}, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `UPDATE cdn_distributions SET phase='confirmed',next_check=UTC_TIMESTAMP(6),detail='' WHERE site_id=UNHEX(?)`, site); err != nil {
			return Distribution{}, err
		}
		if err = saveIdempotency(ctx, tx, actor, site, action, key, digest, []byte(revision)); err != nil {
			return Distribution{}, err
		}
		if err = recordAudit(ctx, tx, platformScopeID, actor, action, site, digest[:]); err != nil {
			return Distribution{}, err
		}
		r.Phase = "confirmed"
		r.Detail = ""
	}
	view, err := distributionView(ctx, tx, site, r)
	if err != nil {
		return Distribution{}, err
	}
	return view, tx.Commit()
}
