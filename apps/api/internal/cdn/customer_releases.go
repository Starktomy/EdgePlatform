package cdn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/machinestream"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

const (
	customerReleaseJobWindow = 15 * time.Minute
	maxCustomerPrefetchPaths = 512
	maxCustomerPrefetchPath  = 2048
)

type ReleaseJob struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	ErrorCode string `json:"error_code,omitempty"`
}

type machinePublishState struct {
	machine    []byte
	base       uint64
	plan       *artifact.CDNPlan
	listen     netip.AddrPort
	expiresAt  time.Time
	renewAfter uint32
}

type jobReleaseRef struct {
	machine  []byte
	revision uint64
}

func normalizeSHA256(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != sha256.Size*2 {
		return "", ErrInvalid
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", ErrInvalid
	}
	return value, nil
}

func encodeReleaseJobRef(siteID string, revision uint64, jobID string, machines []string,
	published []machinestream.PublishedCDN) ([]byte, error) {
	revisionRaw, err := encodeSiteRevision(siteID, revision)
	if err != nil {
		return nil, err
	}
	if !validID(jobID) {
		return nil, ErrInvalid
	}
	jobRaw, err := hex.DecodeString(jobID)
	if err != nil {
		return nil, ErrInvalid
	}
	if len(machines) != len(published) || len(machines) > maxSiteReplicas {
		return nil, ErrInvalid
	}
	out := make([]byte, 40+len(machines)*24)
	copy(out[:24], revisionRaw)
	copy(out[24:40], jobRaw)
	offset := 40
	for index, machine := range machines {
		raw, err := hex.DecodeString(machine)
		if err != nil || len(raw) != 16 {
			return nil, ErrInvalid
		}
		copy(out[offset:offset+16], raw)
		binary.BigEndian.PutUint64(out[offset+16:offset+24], published[index].Revision)
		offset += 24
	}
	return out, nil
}

func decodeReleaseJobRef(raw []byte) (string, uint64, string, []jobReleaseRef, error) {
	if len(raw) < 40 || (len(raw)-40)%24 != 0 || (len(raw)-40)/24 > maxSiteReplicas {
		return "", 0, "", nil, ErrInvalid
	}
	siteID, revision, err := decodeSiteRevision(raw[:24])
	if err != nil {
		return "", 0, "", nil, err
	}
	refs := make([]jobReleaseRef, 0, (len(raw)-40)/24)
	for offset := 40; offset < len(raw); offset += 24 {
		refs = append(refs, jobReleaseRef{machine: append([]byte(nil), raw[offset:offset+16]...),
			revision: binary.BigEndian.Uint64(raw[offset+16 : offset+24])})
	}
	return siteID, revision, hex.EncodeToString(raw[24:40]), refs, nil
}

func releaseJobClientKey(action, actor, scope, key string) string {
	digest := sha256.Sum256([]byte(action + "|" + actor + "|" + scope + "|" + key))
	return action + ":" + hex.EncodeToString(digest[:16])
}

func createReleaseJobTx(ctx context.Context, tx *sql.Tx, orgID, projectID, clientKey string,
	requestDigest [32]byte, deadline time.Time) (string, error) {
	jobID, err := newID()
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,org_id,client_key,request_digest,state,deadline,project_id)
 VALUES(UNHEX(?),UNHEX(?),?,?,'running',?,UNHEX(?))`,
		jobID, orgID, []byte(clientKey), requestDigest[:], deadline, projectID)
	if isDuplicate(err) {
		return "", ErrConflict
	}
	return jobID, err
}

func placementMachineIDsTx(ctx context.Context, tx *sql.Tx, siteID string, lock bool) ([]string, error) {
	query := `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id`
	if lock {
		query += " FOR UPDATE"
	}
	rows, err := tx.QueryContext(ctx, query, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	machines := make([]string, 0)
	for rows.Next() {
		var machine string
		if err := rows.Scan(&machine); err != nil {
			return nil, err
		}
		machines = append(machines, machine)
	}
	return machines, rows.Err()
}

func lockSiteMachinesTx(ctx context.Context, tx *sql.Tx, siteID string) ([]string, error) {
	machines, err := placementMachineIDsTx(ctx, tx, siteID, false)
	if err != nil {
		return nil, err
	}
	for _, machine := range machines {
		lifecycle, capable, err := lockMachine(ctx, tx, machine)
		if errors.Is(err, ErrNotFound) {
			return nil, ruleError("release_unavailable", "站点副本节点不存在，请先由运营修复放置", ErrConflict)
		}
		if err != nil {
			return nil, err
		}
		if lifecycle == "revoked" || lifecycle != "online" && lifecycle != "enrolled" && lifecycle != "unknown" || !capable {
			return nil, ruleError("machine_unavailable", "站点副本节点当前不能接收 CDN 发布", ErrConflict)
		}
	}
	return machines, nil
}

func lockSiteForReleaseTx(ctx context.Context, tx *sql.Tx, project, siteID string) (Site, error) {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`,
		siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return Site{}, ErrNotFound
	}
	if err != nil {
		return Site{}, err
	}
	return loadSiteTx(ctx, tx, siteID)
}

func requireSiteProjectTx(ctx context.Context, tx *sql.Tx, project, siteID string) error {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func sameMachines(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	left = append([]string(nil), left...)
	right = append([]string(nil), right...)
	sort.Strings(left)
	sort.Strings(right)
	return slices.Equal(left, right)
}

func listenerFromPlan(plan *artifact.CDNPlan) (netip.AddrPort, error) {
	if plan == nil || len(plan.Listeners) != 1 || plan.Listeners[0] == nil {
		return netip.AddrPort{}, ruleError("release_unavailable", "当前节点发布缺少唯一 CDN 监听", ErrConflict)
	}
	listener := plan.Listeners[0]
	address, ok := netip.AddrFromSlice(listener.Address)
	if !ok || listener.Port == 0 || listener.Port > 65535 || listener.Transport != artifact.Listener_TCP ||
		address.IsUnspecified() || address.IsMulticast() || address.Zone() != "" {
		return netip.AddrPort{}, ruleError("release_unavailable", "当前节点发布监听无效", ErrConflict)
	}
	return netip.AddrPortFrom(address.Unmap(), uint16(listener.Port)), nil
}

// loadMachinePublishStateTx starts from the current desired machine snapshot.
// Publishing one site must leave other sites at their last approved machine
// version instead of promoting their pending drafts.
func (s *Service) loadMachinePublishStateTx(ctx context.Context, tx *sql.Tx, machineID string) (machinePublishState, error) {
	var state machinePublishState
	var err error
	state.machine, err = hex.DecodeString(machineID)
	if err != nil || len(state.machine) != 16 {
		return machinePublishState{}, ErrInvalid
	}
	err = tx.QueryRowContext(ctx, `SELECT desired_rev FROM assignments
 WHERE machine_id=? AND module=3 AND retired_at IS NULL FOR UPDATE`, state.machine).Scan(&state.base)
	if errors.Is(err, sql.ErrNoRows) {
		return machinePublishState{}, ruleError("release_unavailable", "节点尚无 CDN 发布基线，请先由运营发布初始快照", ErrConflict)
	}
	if err != nil {
		return machinePublishState{}, err
	}
	var revision uint64
	var raw []byte
	var verified sql.NullBool
	var expired bool
	err = tx.QueryRowContext(ctx, `SELECT r.revision,r.cdn_manifest,r.expires_at,r.renew_seconds,r.verified,
 r.expires_at<=UTC_TIMESTAMP(6)
 FROM cdn_releases r JOIN assignments a ON a.id=r.assignment_id AND r.revision=a.desired_rev
 WHERE r.machine_id=? AND a.module=3 AND a.retired_at IS NULL ORDER BY r.revision DESC LIMIT 1 FOR UPDATE`,
		state.machine).Scan(&revision, &raw, &state.expiresAt, &state.renewAfter, &verified, &expired)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (len(raw) == 0 || expired || verified.Valid && !verified.Bool) {
		return machinePublishState{}, ruleError("release_unavailable", "节点当前没有可续写的已验证 CDN 快照，请先由运营重新发布", ErrConflict)
	}
	if err != nil {
		return machinePublishState{}, err
	}
	if revision != state.base {
		return machinePublishState{}, ErrConflict
	}
	var manifest artifact.Manifest
	if err = proto.Unmarshal(raw, &manifest); err != nil || manifest.GetCdn() == nil || manifest.GetDesired().GetRevision() != revision ||
		!bytes.Equal(manifest.MachineId, state.machine) {
		return machinePublishState{}, ErrConflict
	}
	state.plan = manifest.GetCdn()
	if state.listen, err = listenerFromPlan(state.plan); err != nil {
		return machinePublishState{}, err
	}
	if state.renewAfter > 0 && verified.Valid && verified.Bool {
		proposed := time.Now().UTC().Truncate(time.Millisecond).Add(time.Duration(state.renewAfter) * time.Second)
		if proposed.After(state.expiresAt) {
			state.expiresAt = proposed
		}
	}
	if !state.expiresAt.After(time.Now().Add(minReleaseSeconds * time.Second)) {
		return machinePublishState{}, ruleError("release_expiring", "节点当前快照即将到期，请先由运营重新发布", ErrConflict)
	}
	return state, nil
}

func mergeSiteIntoPlan(plan *artifact.CDNPlan, target *artifact.Site) error {
	sites := make([]*artifact.Site, 0, len(plan.Sites)+1)
	for _, site := range plan.Sites {
		if site == nil || target != nil && bytes.Equal(site.Id, target.Id) {
			continue
		}
		sites = append(sites, site)
	}
	if target != nil {
		sites = append(sites, target)
	}
	if len(sites) > maxPlanSites {
		return ruleError("too_many_sites", "单机 CDN 快照最多包含 128 个站点", ErrConflict)
	}
	seen := make(map[string]bool)
	for _, site := range sites {
		for _, host := range site.VerifiedHosts {
			if seen[host] || len(seen) >= maxPlanHosts {
				return ruleError("host_conflict", "多个站点声明了同一域名或域名数量超过上限", ErrConflict)
			}
			seen[host] = true
		}
	}
	sort.Slice(sites, func(i, j int) bool { return bytes.Compare(sites[i].Id, sites[j].Id) < 0 })
	plan.Sites = sites
	return nil
}

func (s *Service) publishSnapshotAcrossPlacementsTx(ctx context.Context, tx *sql.Tx, site Site,
	hosts, machines []string) ([]machinestream.PublishedCDN, time.Time, error) {
	if len(machines) == 0 {
		return nil, time.Time{}, ruleError("site_not_placed", "站点尚未放置到 CDN 节点", ErrConflict)
	}
	if len(hosts) > maxPlanHosts {
		return nil, time.Time{}, ruleError("too_many_hosts", "站点域名数量超过发布上限", ErrConflict)
	}
	results := make([]machinestream.PublishedCDN, 0, len(machines))
	var deadline time.Time
	for _, machine := range machines {
		state, err := s.loadMachinePublishStateTx(ctx, tx, machine)
		if err != nil {
			return nil, time.Time{}, err
		}
		var target *artifact.Site
		if site.Enabled {
			target, err = s.compileSiteForMachineTx(ctx, tx, machine, state.listen, site, hosts)
			if err != nil {
				return nil, time.Time{}, err
			}
		}
		if err = s.retainAuthorizedTx(ctx, tx, state.machine, state.plan, false); err != nil {
			return nil, time.Time{}, err
		}
		if err = mergeSiteIntoPlan(state.plan, target); err != nil {
			return nil, time.Time{}, err
		}
		published, err := publishLeasedTx(ctx, tx, state.machine, state.base, state.plan, state.expiresAt, state.renewAfter)
		if errors.Is(err, machinestream.ErrCDNConflict) {
			return nil, time.Time{}, ruleError("release_conflict", "站点发布版本已被其他操作更新，请刷新后重试", ErrConflict)
		}
		if errors.Is(err, machinestream.ErrCDNUnavailable) {
			return nil, time.Time{}, ruleError("machine_unavailable", "节点暂不可接收 CDN 发布", ErrConflict)
		}
		if err != nil {
			return nil, time.Time{}, err
		}
		results = append(results, published)
		if deadline.IsZero() || state.expiresAt.Before(deadline) {
			deadline = state.expiresAt
		}
	}
	return results, deadline, nil
}

func (s *Service) customerReleaseJobStateTx(ctx context.Context, tx *sql.Tx, jobID, siteID string,
	revision uint64, releases []jobReleaseRef) (ReleaseJob, error) {
	job := ReleaseJob{ID: jobID, State: "running"}
	var stored string
	var deadline time.Time
	err := tx.QueryRowContext(ctx, `SELECT state,deadline FROM jobs WHERE id=UNHEX(?) FOR UPDATE`, jobID).Scan(&stored, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseJob{}, ErrNotFound
	}
	if err != nil {
		return ReleaseJob{}, err
	}
	if len(releases) > 0 {
		verifiedCount := 0
		for _, release := range releases {
			var verified sql.NullBool
			var errorCode string
			var expired bool
			err = tx.QueryRowContext(ctx, `SELECT verified,COALESCE(error_code,''),expires_at<=UTC_TIMESTAMP(6)
 FROM cdn_releases WHERE machine_id=? AND revision=?`, release.machine, release.revision).
				Scan(&verified, &errorCode, &expired)
			if errors.Is(err, sql.ErrNoRows) {
				job.State, job.ErrorCode = "failed", "release_missing"
				continue
			}
			if err != nil {
				return ReleaseJob{}, err
			}
			switch {
			case errorCode != "" || verified.Valid && !verified.Bool:
				job.State, job.ErrorCode = "failed", errorCode
			case expired:
				if job.State != "failed" {
					job.State, job.ErrorCode = "failed", "expired"
				}
			case verified.Valid && verified.Bool && !expired:
				verifiedCount++
			}
		}
		if job.State != "failed" && verifiedCount == len(releases) {
			job.State = "completed"
		}
		if job.State == "running" && deadline.Before(time.Now()) {
			job.State, job.ErrorCode = "failed", "job_timeout"
		}
		if job.State != stored || job.State == "failed" {
			terminal := job.State == "completed" || job.State == "failed"
			_, err = tx.ExecContext(ctx, `UPDATE jobs SET state=?,decision=IF(?,?,decision),decided_at=IF(?,UTC_TIMESTAMP(6),decided_at)
 WHERE id=UNHEX(?)`, job.State, terminal, job.State, terminal, jobID)
			if err != nil {
				return ReleaseJob{}, err
			}
		}
		return job, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.cache_namespace,p.certificate_sha256,p.public_cache_ttl_seconds,p.denied_paths,
 r.verified,COALESCE(r.error_code,''),COALESCE(r.expires_at<=UTC_TIMESTAMP(6),FALSE),r.cdn_manifest
 FROM cdn_placements p
 LEFT JOIN assignments a ON a.machine_id=p.machine_id AND a.module=3 AND a.retired_at IS NULL
 LEFT JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 WHERE p.site_id=UNHEX(?) ORDER BY p.created_at,p.id`, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	defer rows.Close()
	placements := 0
	verifiedCount := 0
	for rows.Next() {
		placements++
		var namespace, certificate, pathsRaw, raw []byte
		var ttl uint32
		var verified sql.NullBool
		var expired bool
		var errorCode string
		if err = rows.Scan(&namespace, &certificate, &ttl, &pathsRaw, &verified, &errorCode, &expired, &raw); err != nil {
			return ReleaseJob{}, err
		}
		if errorCode != "" || verified.Valid && !verified.Bool {
			job.State, job.ErrorCode = "failed", errorCode
			continue
		}
		if !verified.Valid || len(raw) == 0 || expired {
			continue
		}
		var paths []string
		if json.Unmarshal(pathsRaw, &paths) != nil {
			return ReleaseJob{}, ErrInvalid
		}
		contains, current, err := containsSite(raw, mustBytes16(siteID), revision, namespace, certificate, ttl, paths)
		if err != nil {
			return ReleaseJob{}, err
		}
		if contains && current {
			verifiedCount++
		}
	}
	if err = rows.Err(); err != nil {
		return ReleaseJob{}, err
	}
	switch {
	case job.State == "failed":
		// Keep the first concrete node error code.
	case placements > 0 && verifiedCount == placements:
		job.State = "completed"
	case deadline.Before(time.Now()):
		job.State = "failed"
		job.ErrorCode = "job_timeout"
	default:
		job.State = "running"
	}
	if job.State != stored || job.State == "failed" {
		terminal := job.State == "completed" || job.State == "failed"
		_, err = tx.ExecContext(ctx, `UPDATE jobs SET state=?,decision=IF(?,?,decision),decided_at=IF(?,UTC_TIMESTAMP(6),decided_at)
 WHERE id=UNHEX(?)`, job.State, terminal, job.State, terminal, jobID)
		if err != nil {
			return ReleaseJob{}, err
		}
	}
	return job, nil
}

func finishReleaseJobDeadline(leaseDeadline time.Time) time.Time {
	limit := time.Now().UTC().Add(customerReleaseJobWindow)
	if leaseDeadline.IsZero() || leaseDeadline.After(limit) {
		return limit
	}
	if leaseDeadline.Before(time.Now().Add(time.Minute)) {
		return time.Now().UTC().Add(time.Minute)
	}
	return leaseDeadline
}

// PublishSite promotes the current immutable site version to every placement.
// It merges into each machine's existing approved snapshot and waits for the
// node receipt in the resulting cdn_releases row.
func (s *Service) PublishSite(ctx context.Context, actor, project, siteID, key, revisionInput, digestInput string) (ReleaseJob, error) {
	return s.ProjectSites(actor, project).PublishSite(ctx, siteID, key, revisionInput, digestInput)
}

func (op SiteOperations) PublishSite(ctx context.Context, siteID, key, revisionInput, digestInput string) (ReleaseJob, error) {
	s, actor := op.service, op.actor
	if !validID(actor) || !validID(siteID) || !validKey(key) {
		return ReleaseJob{}, ErrInvalid
	}
	revision, err := parseRevision(revisionInput)
	if err != nil {
		return ReleaseJob{}, err
	}
	digest, err := normalizeSHA256(digestInput)
	if err != nil {
		return ReleaseJob{}, err
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	defer tx.Rollback()
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return ReleaseJob{}, err
	}
	const action = "cdn.site.release"
	requestDigest := sha256.Sum256([]byte(action + "|" + project + "|" + siteID + "|" + strconv.FormatUint(revision, 10) + "|" + digest))
	if found, result, err := idempotency(ctx, tx, actor, siteID, action, key, requestDigest, true); err != nil {
		return ReleaseJob{}, err
	} else if found {
		gotSite, gotRevision, jobID, releases, err := decodeReleaseJobRef(result)
		if err != nil || gotSite != siteID {
			return ReleaseJob{}, ErrConflict
		}
		job, err := s.customerReleaseJobStateTx(ctx, tx, jobID, siteID, gotRevision, releases)
		if err == nil {
			_ = tx.Commit()
		}
		return job, err
	}
	if err = requireSiteProjectTx(ctx, tx, project, siteID); err != nil {
		return ReleaseJob{}, err
	}

	machines, err := lockSiteMachinesTx(ctx, tx, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	site, err := lockSiteForReleaseTx(ctx, tx, project, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	lockedMachines, err := placementMachineIDsTx(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	if !sameMachines(machines, lockedMachines) {
		return ReleaseJob{}, ErrConflict
	}
	siteRevision, err := parseRevision(site.Revision)
	if err != nil {
		return ReleaseJob{}, ErrInvalid
	}
	snapshot, err := loadVersionSnapshotTx(ctx, tx, siteID, siteRevision)
	if errors.Is(err, ErrNotFound) {
		return ReleaseJob{}, ErrConflict
	}
	if err != nil {
		return ReleaseJob{}, err
	}
	if siteRevision != revision || snapshot.Digest != digest {
		return ReleaseJob{}, ruleError("version_conflict", "站点配置已变化，请刷新后发布当前版本；旧版本请使用回滚", ErrConflict)
	}
	hosts := sortedVerifiedDomains(site.Domains)
	published, leaseDeadline, err := s.publishSnapshotAcrossPlacementsTx(ctx, tx, site, hosts, machines)
	if err != nil {
		return ReleaseJob{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE site_versions SET state='pending' WHERE site_id=UNHEX(?) AND revision=?`, siteID, revision); err != nil {
		return ReleaseJob{}, err
	}
	jobID, err := createReleaseJobTx(ctx, tx, projectAccess.orgID, project,
		releaseJobClientKey(action, actor, siteID, key), requestDigest, finishReleaseJobDeadline(leaseDeadline))
	if err != nil {
		return ReleaseJob{}, err
	}
	result, err := encodeReleaseJobRef(siteID, revision, jobID, machines, published)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = saveIdempotency(ctx, tx, actor, siteID, action, key, requestDigest, result); err != nil {
		return ReleaseJob{}, err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, action, siteID, requestDigest[:]); err != nil {
		return ReleaseJob{}, err
	}
	job, err := s.customerReleaseJobStateTx(ctx, tx, jobID, siteID, revision, nil)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = tx.Commit(); err != nil {
		return ReleaseJob{}, err
	}
	return job, nil
}

func snapshotHostsForRollback(snapshot versionSnapshot, site Site) ([]string, error) {
	live := sortedVerifiedDomains(site.Domains)
	hosts := live
	if snapshot.Known && len(snapshot.Metadata.Hosts) > 0 {
		for _, host := range snapshot.Metadata.Hosts {
			if !slices.Contains(live, host) {
				return nil, ruleError("domain_unavailable", "回滚快照中的域名当前未验证，不能重新发布", ErrConflict)
			}
		}
		hosts = append([]string(nil), snapshot.Metadata.Hosts...)
	}
	return hosts, nil
}

// RollbackSite materializes the selected immutable snapshot as a new, higher
// revision, then publishes it through the same receipt-backed path as a release.
func (s *Service) RollbackSite(ctx context.Context, actor, project, siteID, key, targetInput string) (ReleaseJob, error) {
	return s.ProjectSites(actor, project).RollbackSite(ctx, siteID, key, targetInput, 0)
}

func (op SiteOperations) RollbackSite(ctx context.Context, siteID, key, targetInput string, expected uint64) (ReleaseJob, error) {
	s, actor := op.service, op.actor
	if !validID(actor) || !validID(siteID) || !validKey(key) {
		return ReleaseJob{}, ErrInvalid
	}
	targetRevision, err := parseRevision(targetInput)
	if err != nil {
		return ReleaseJob{}, err
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	defer tx.Rollback()
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return ReleaseJob{}, err
	}
	const action = "cdn.site.rollback"
	requestDigest := sha256.Sum256([]byte(action + "|" + project + "|" + siteID + "|" + strconv.FormatUint(targetRevision, 10)))
	if op.staff {
		requestDigest = sha256.Sum256([]byte(action + "|" + project + "|" + siteID + "|" + strconv.FormatUint(targetRevision, 10) + "|" + strconv.FormatUint(expected, 10)))
	}
	if found, result, err := idempotency(ctx, tx, actor, siteID, action, key, requestDigest, true); err != nil {
		return ReleaseJob{}, err
	} else if found {
		gotSite, gotRevision, jobID, releases, err := decodeReleaseJobRef(result)
		if err != nil || gotSite != siteID {
			return ReleaseJob{}, ErrConflict
		}
		job, err := s.customerReleaseJobStateTx(ctx, tx, jobID, siteID, gotRevision, releases)
		if err == nil {
			_ = tx.Commit()
		}
		return job, err
	}
	if err = requireSiteProjectTx(ctx, tx, project, siteID); err != nil {
		return ReleaseJob{}, err
	}

	machines, err := lockSiteMachinesTx(ctx, tx, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	site, err := lockSiteForReleaseTx(ctx, tx, project, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	lockedMachines, err := placementMachineIDsTx(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	if !sameMachines(machines, lockedMachines) {
		return ReleaseJob{}, ErrConflict
	}
	currentRevision, err := parseRevision(site.Revision)
	if err != nil || currentRevision == ^uint64(0) {
		return ReleaseJob{}, ErrConflict
	}
	if op.staff && currentRevision != expected {
		return ReleaseJob{}, ErrPrecondition
	}
	if targetRevision >= currentRevision {
		return ReleaseJob{}, ruleError("invalid_rollback_target", "回滚目标必须是当前版本之前的历史版本", ErrConflict)
	}
	snapshot, err := loadVersionSnapshotTx(ctx, tx, siteID, targetRevision)
	if errors.Is(err, ErrNotFound) {
		return ReleaseJob{}, ruleError("rollback_target_missing", "回滚目标版本不存在", ErrConflict)
	}
	if err != nil {
		return ReleaseJob{}, err
	}
	if len(snapshot.Origins) == 0 {
		return ReleaseJob{}, ruleError("rollback_snapshot_invalid", "回滚目标缺少可用配置", ErrConflict)
	}
	hosts, err := snapshotHostsForRollback(snapshot, site)
	if err != nil {
		return ReleaseJob{}, err
	}
	label, enabled := site.Label, site.Enabled
	if snapshot.Known {
		if snapshot.Metadata.Label != "" {
			label = snapshot.Metadata.Label
		}
		enabled = snapshot.Metadata.Enabled
	}
	newRevision := currentRevision + 1
	versionID, _, err := insertSnapshotVersion(ctx, tx, siteID, newRevision, currentRevision, label, enabled,
		hosts, snapshot.Origins, snapshot.WAF)
	if err != nil {
		return ReleaseJob{}, err
	}
	versionBytes, err := hexBytes(versionID)
	if err != nil {
		return ReleaseJob{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE cdn_sites SET revision=?,config_ref=?,label=?,enabled=?
 WHERE id=UNHEX(?) AND revision=?`, newRevision, versionBytes, label, enabled, siteID, currentRevision)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = requireOne(result); err != nil {
		return ReleaseJob{}, err
	}
	site.Revision, site.Label, site.Enabled, site.Origins = strconv.FormatUint(newRevision, 10), label, enabled, snapshot.Origins
	site.State = siteState(enabled, site.Domains)
	published, leaseDeadline, err := s.publishSnapshotAcrossPlacementsTx(ctx, tx, site, hosts, machines)
	if err != nil {
		return ReleaseJob{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE site_versions SET state='pending' WHERE id=UNHEX(?)`, versionID); err != nil {
		return ReleaseJob{}, err
	}
	jobID, err := createReleaseJobTx(ctx, tx, projectAccess.orgID, project,
		releaseJobClientKey(action, actor, siteID, key), requestDigest, finishReleaseJobDeadline(leaseDeadline))
	if err != nil {
		return ReleaseJob{}, err
	}
	jobRef, err := encodeReleaseJobRef(siteID, newRevision, jobID, machines, published)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = saveIdempotency(ctx, tx, actor, siteID, action, key, requestDigest, jobRef); err != nil {
		return ReleaseJob{}, err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, action, siteID, requestDigest[:]); err != nil {
		return ReleaseJob{}, err
	}
	job, err := s.customerReleaseJobStateTx(ctx, tx, jobID, siteID, newRevision, nil)
	if err != nil {
		return ReleaseJob{}, err
	}
	if err = tx.Commit(); err != nil {
		return ReleaseJob{}, err
	}
	return job, nil
}

func normalizePrefetchPaths(input []string) ([]string, error) {
	if len(input) == 0 || len(input) > maxCustomerPrefetchPaths {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(input))
	out := make([]string, 0, len(input))
	for _, raw := range input {
		if raw == "" || len(raw) > maxCustomerPrefetchPath || !utf8.ValidString(raw) ||
			strings.IndexFunc(raw, unicode.IsControl) >= 0 || strings.IndexFunc(raw, unicode.IsSpace) >= 0 || strings.Contains(raw, "*") || !validPathPolicy(raw) {
			return nil, ErrInvalid
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	sort.Strings(out)
	return out, nil
}

func loadCacheJobViewTx(ctx context.Context, tx *sql.Tx, jobID []byte, action string) (ReleaseJob, error) {
	var job ReleaseJob
	var state string
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(j.id)),j.state,j.state='running' AND j.deadline<=UTC_TIMESTAMP(6)
 FROM jobs j JOIN cache_jobs c ON c.job_id=j.id AND c.action_key=? WHERE j.id=?`, action, jobID).Scan(&job.ID, &state, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseJob{}, ErrNotFound
	}
	if err != nil {
		return ReleaseJob{}, err
	}
	if expired {
		state = "failed"
		job.ErrorCode = "job_timeout"
	}
	job.State = state
	return job, nil
}

// Prefetch records an independent cache job and reissues each site's current
// approved snapshot. cache_job_targets are settled only by verified node
// receipts, so an unreachable replica never appears complete.
func (s *Service) Prefetch(ctx context.Context, actor, project, siteID, key string, inputPaths []string) (ReleaseJob, error) {
	return s.ProjectSites(actor, project).Prefetch(ctx, siteID, key, inputPaths)
}

func (op SiteOperations) Prefetch(ctx context.Context, siteID, key string, inputPaths []string) (ReleaseJob, error) {
	s, actor := op.service, op.actor
	if !validID(actor) || !validID(siteID) || !validKey(key) {
		return ReleaseJob{}, ErrInvalid
	}
	paths, err := normalizePrefetchPaths(inputPaths)
	if err != nil {
		return ReleaseJob{}, err
	}
	pathsRaw, err := json.Marshal(paths)
	if err != nil {
		return ReleaseJob{}, ErrInvalid
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	defer tx.Rollback()
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	requestDigest := sha256.Sum256([]byte("cdn.prefetch|" + project + "|" + siteID + "|" + strings.Join(paths, "\n")))
	keyDigest := sha256.Sum256([]byte(actor + "|" + project + "|" + siteID + "|" + key))
	clientKey := "cdn.prefetch:" + hex.EncodeToString(keyDigest[:])
	var jobID []byte
	var priorDigest []byte
	var priorState string
	err = tx.QueryRowContext(ctx, `SELECT id,request_digest,state FROM jobs
 WHERE org_id=UNHEX(?) AND client_key=? FOR UPDATE`, projectAccess.orgID, []byte(clientKey)).Scan(&jobID, &priorDigest, &priorState)
	if err == nil {
		if !bytes.Equal(priorDigest, requestDigest[:]) {
			return ReleaseJob{}, ErrConflict
		}
		job, loadErr := loadCacheJobViewTx(ctx, tx, jobID, "prefetch")
		if loadErr == nil {
			_ = tx.Commit()
		}
		return job, loadErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ReleaseJob{}, err
	}
	if err = requireSiteProjectTx(ctx, tx, project, siteID); err != nil {
		return ReleaseJob{}, err
	}
	machines, err := lockSiteMachinesTx(ctx, tx, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	site, err := lockSiteForReleaseTx(ctx, tx, project, siteID)
	if err != nil {
		return ReleaseJob{}, err
	}
	lockedMachines, err := placementMachineIDsTx(ctx, tx, siteID, true)
	if err != nil {
		return ReleaseJob{}, err
	}
	if !sameMachines(machines, lockedMachines) {
		return ReleaseJob{}, ErrConflict
	}
	if !site.Enabled {
		return ReleaseJob{}, ruleError("site_disabled", "已停用的站点不能预热", ErrConflict)
	}
	status, err := siteDeploymentStatusTx(ctx, tx, site)
	if err != nil {
		return ReleaseJob{}, err
	}
	if status.State != "verified" {
		return ReleaseJob{}, ruleError("deployment_not_ready", "请先发布当前站点版本并等待全部节点回执", ErrConflict)
	}
	if err = checkPrefetchCapacityTx(ctx, tx, siteID, len(paths)); err != nil {
		return ReleaseJob{}, ruleError("prefetch_queue_full", "预热任务过多，请等待现有任务完成后重试", err)
	}
	var generation uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0)+1 FROM cache_jobs
 WHERE site_id=UNHEX(?) AND action_key='prefetch'`, siteID).Scan(&generation); err != nil {
		return ReleaseJob{}, err
	}
	if generation == 0 || generation == ^uint64(0) {
		return ReleaseJob{}, ErrConflict
	}
	jobID, err = hex.DecodeString(mustUUID())
	if err != nil || len(jobID) != 16 {
		return ReleaseJob{}, ErrInvalid
	}
	deadline := time.Now().UTC().Add(purgeReleaseWindow).Truncate(time.Second)
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,org_id,client_key,request_digest,state,deadline,project_id)
 VALUES(?,?,?,?, 'queued', ?,?)`, jobID, mustBytes16(projectAccess.orgID), []byte(clientKey), requestDigest[:], deadline, mustBytes16(project))
	if err != nil {
		if isDuplicate(err) {
			return ReleaseJob{}, ErrConflict
		}
		return ReleaseJob{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cache_jobs(id,site_id,job_id,action_key,paths,generation,deadline)
 VALUES(?,?,?, 'prefetch', ?, ?, ?)`, mustBytes16(mustUUID()), mustBytes16(siteID), jobID, pathsRaw, generation, deadline)
	if err != nil {
		return ReleaseJob{}, err
	}
	if len(machines) == 0 {
		return ReleaseJob{}, ruleError("site_not_placed", "站点尚未放置到 CDN 节点", ErrConflict)
	}
	for _, machine := range machines {
		published, err := s.amendPublishedSiteTx(ctx, tx, mustBytes16(machine), siteID, nil)
		if err != nil {
			return ReleaseJob{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO cache_job_targets(job_id,assignment_id,revision,state)
 VALUES(?,?,?,'running')`, jobID, published.AssignmentID, published.Revision); err != nil {
			return ReleaseJob{}, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE jobs SET state='running' WHERE id=? AND state='queued'`, jobID); err != nil {
		return ReleaseJob{}, err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.prefetch.create", siteID, requestDigest[:]); err != nil {
		return ReleaseJob{}, err
	}
	if err = tx.Commit(); err != nil {
		return ReleaseJob{}, err
	}
	return ReleaseJob{ID: hex.EncodeToString(jobID), State: "running"}, nil
}
