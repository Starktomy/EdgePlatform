package cdn

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"edge.local/platform/apps/api/internal/machinestream"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

func persistSources(ctx context.Context, tx *sql.Tx, t DistributionTarget) error {
	if _, err := tx.ExecContext(ctx, `UPDATE cdn_placements SET manual_source=?,drain_since=NULL WHERE id=UNHEX(?)`, t.Manual, t.PlacementID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM cdn_placement_clusters WHERE placement_id=UNHEX(?)`, t.PlacementID); err != nil {
		return err
	}
	for _, pool := range t.Sources {
		res, err := tx.ExecContext(ctx, `INSERT INTO cdn_placement_clusters(placement_id,pool_id,region,weight,priority)
 SELECT UNHEX(?),m.pool_id,p.region,m.weight,x.priority FROM pool_members m
 JOIN machine_pools p ON p.id=m.pool_id JOIN cdn_cluster_members x ON x.member_id=m.id
 WHERE m.pool_id=UNHEX(?) AND m.machine_id=UNHEX(?) AND m.drain=FALSE AND x.enabled=TRUE`, t.PlacementID, pool, t.MachineID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			return ErrConflict
		}
	}
	return nil
}

func ensureClusterPlacement(ctx context.Context, tx *sql.Tx, r rollout, t DistributionTarget) (DistributionTarget, error) {
	v := r.Input
	site := r.approval.SiteID
	if t.PlacementID == "" {
		id, err := newID()
		if err != nil {
			return t, err
		}
		ns, err := randomNamespace()
		if err != nil {
			return t, err
		}
		paths, _ := json.Marshal(v.DeniedPaths)
		_, err = tx.ExecContext(ctx, `INSERT INTO cdn_placements
 (id,site_id,machine_id,certificate_sha256,cache_namespace,revision,public_cache_ttl_seconds,denied_paths,created_at,updated_at,manual_source)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),?,1,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6),FALSE)`,
			id, site, t.MachineID, v.CertificateSHA256, ns, v.PublicCacheTTLSeconds, paths)
		if err != nil {
			return t, err
		}
		t.PlacementID = id
	} else if t.Action == "retry" {
		paths, _ := json.Marshal(v.DeniedPaths)
		if _, err := tx.ExecContext(ctx, `UPDATE cdn_placements SET certificate_sha256=UNHEX(?),public_cache_ttl_seconds=?,denied_paths=?,
 revision=revision+1,updated_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?) AND manual_source=FALSE`, v.CertificateSHA256, v.PublicCacheTTLSeconds, paths, t.PlacementID); err != nil {
			return t, err
		}
	}
	return t, persistSources(ctx, tx, t)
}

// Take the last acknowledged snapshot, never a failed or pending version. A
// new machine may start without one. Sharing an existing machine cannot
// extend other sites' deadlines or silently publish their drafts.
func clusterBaseline(ctx context.Context, tx *sql.Tx, t DistributionTarget) (machinePublishState, error) {
	state := machinePublishState{machine: mustBytes16(t.MachineID), renewAfter: 3600, expiresAt: time.Now().UTC().Add(time.Hour)}
	var active uint64
	var pending bool
	var raw []byte
	var expires sql.NullTime
	var renew sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT a.desired_rev,a.active_rev,
 COALESCE(d.verified IS NULL AND d.error_code IS NULL AND d.expires_at>UTC_TIMESTAMP(6),FALSE),
 r.cdn_manifest,r.expires_at,r.renew_seconds FROM assignments a
 LEFT JOIN cdn_releases d ON d.assignment_id=a.id AND d.revision=a.desired_rev
 LEFT JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.active_rev AND r.verified=TRUE AND (r.error_code IS NULL OR r.error_code='')
 WHERE a.machine_id=? AND a.module=3 AND a.retired_at IS NULL FOR UPDATE`, state.machine).Scan(&state.base, &active, &pending, &raw, &expires, &renew)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return state, err
	}
	if pending {
		return state, ruleError("cluster_pending", "该机器正在等待上一份发布回执", ErrConflict)
	}
	if active == 0 {
		state.plan = &artifact.CDNPlan{Listeners: clusterListeners(t.Listeners)}
	} else {
		var m artifact.Manifest
		if len(raw) == 0 || proto.Unmarshal(raw, &m) != nil || m.GetDesired().GetRevision() != active || !bytes.Equal(m.MachineId, state.machine) {
			return state, ErrConflict
		}
		state.plan = m.GetCdn()
		listeners, err := planListeners(state.plan)
		if err != nil {
			return state, err
		}
		if !slices.Equal(listeners, t.Listeners) {
			return state, ruleError("cluster_listener_conflict", "活动监听发生变化，请重新预览", ErrConflict)
		}
		if len(state.plan.Sites) > 0 {
			if !expires.Valid || expires.Time.Before(time.Now().Add(minReleaseSeconds*time.Second)) {
				return state, ruleError("cluster_expiring", "已验证快照即将到期，请先续期", ErrConflict)
			}
			state.expiresAt = expires.Time
			state.renewAfter = uint32(renew.Int64)
		}
	}
	state.listen, err = listenerFromPlan(state.plan)
	return state, err
}

func (s *Service) publishClusterTarget(ctx context.Context, tx *sql.Tx, r rollout, t DistributionTarget, withdraw bool) (machinestream.PublishedCDN, error) {
	var empty machinestream.PublishedCDN
	machine, err := machineForDistribution(ctx, tx, t.MachineID, r.approval.SiteID, true)
	if err != nil {
		return empty, err
	}
	if !machine.live {
		return empty, ruleError("cluster_offline", "请先确认机器在线并通过工作进程探测", ErrConflict)
	}
	state, err := clusterBaseline(ctx, tx, t)
	if err != nil {
		return empty, err
	}
	if err = s.retainAuthorizedTx(ctx, tx, state.machine, state.plan, false); err != nil {
		return empty, err
	}
	if withdraw {
		state.plan.Sites = slices.DeleteFunc(state.plan.Sites, func(v *artifact.Site) bool { return hex.EncodeToString(v.Id) == r.approval.SiteID })
	} else {
		if _, err = ensureClusterPlacement(ctx, tx, r, t); err != nil {
			return empty, err
		}
		site, err := loadSiteTx(ctx, tx, r.approval.SiteID)
		if err != nil {
			return empty, err
		}
		if site.Revision != r.approval.SiteRevision || !site.Enabled || !slices.Equal(sortedVerifiedDomains(site.Domains), r.approval.Hosts) {
			return empty, ErrPrecondition
		}
		target, err := s.compileSiteForMachineTx(ctx, tx, t.MachineID, state.listen, site, r.approval.Hosts)
		if err != nil {
			return empty, err
		}
		until, err := siteDeadlineTx(ctx, tx, target)
		if errors.Is(err, sql.ErrNoRows) {
			return empty, ruleError("cluster_lease", "站点证书或权益已失效", ErrConflict)
		}
		if err != nil {
			return empty, err
		}
		target.ServeUntilMs = until.UnixMilli()
		if err = mergeSiteIntoPlan(state.plan, target); err != nil {
			return empty, err
		}
	}
	return storeLeasedTx(ctx, tx, state.machine, state.base, state.plan, machineDeadline(state.plan, state.expiresAt), state.renewAfter)
}

func checkClusterReceipt(ctx context.Context, tx *sql.Tx, r rollout) (bool, error) {
	var verified sql.NullBool
	var expired, failed, current bool
	err := tx.QueryRowContext(ctx, `SELECT r.verified,r.expires_at<=UTC_TIMESTAMP(6),COALESCE(r.error_code,'')<>'',a.active_rev>=r.revision
 FROM cdn_releases r JOIN assignments a ON a.id=r.assignment_id WHERE r.machine_id=UNHEX(?) AND r.revision=?`, r.AwaitMachine, r.AwaitRevision).Scan(&verified, &expired, &failed, &current)
	if err != nil {
		return false, err
	}
	if expired || failed || verified.Valid && !verified.Bool {
		return false, ruleError("cluster_release_failed", "机器发布失败或超时。保留原服务，请检查证书和监听后重新预览", ErrConflict)
	}
	if !verified.Valid || !current {
		return false, nil
	}
	m, err := machineForDistribution(ctx, tx, r.AwaitMachine, r.approval.SiteID, true)
	if err != nil {
		return false, err
	}
	if r.withdrawing {
		if m.deployed {
			return false, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM cdn_placements WHERE site_id=UNHEX(?) AND machine_id=UNHEX(?) AND drain_since IS NOT NULL AND manual_source=FALSE`, r.approval.SiteID, r.AwaitMachine); err != nil {
			return false, err
		}
		return true, nil
	}
	return m.Ready && !m.draining, nil
}
