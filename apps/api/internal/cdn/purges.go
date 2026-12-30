package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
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
	maxPurgePaths      = 256
	purgeReleaseWindow = 5 * time.Minute
)

type PurgeJob struct {
	ID         string   `json:"id"`
	State      string   `json:"state"`
	Generation string   `json:"generation"`
	Paths      []string `json:"paths"`
	Deadline   string   `json:"deadline"`
}

func normalizePurgePaths(input []string) ([]string, error) {
	if len(input) == 0 || len(input) > maxPurgePaths {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(input))
	out := make([]string, 0, len(input))
	for _, raw := range input {
		if raw == "" || len(raw) > 1024 || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
			return nil, ErrInvalid
		}
		prefix := strings.HasSuffix(raw, "*")
		path := strings.TrimSuffix(raw, "*")
		if strings.Contains(path, "*") || !validPathPolicy(path) {
			return nil, ErrInvalid
		}
		if prefix {
			path += "*"
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (s *Service) Purge(ctx context.Context, actor, project, siteID, key string, inputPaths []string) (PurgeJob, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || !validKey(key) {
		return PurgeJob{}, ErrInvalid
	}
	paths, err := normalizePurgePaths(inputPaths)
	if err != nil {
		return PurgeJob{}, err
	}
	pathRaw, err := json.Marshal(paths)
	if err != nil {
		return PurgeJob{}, ErrInvalid
	}
	digest := sha256.Sum256([]byte("cdn.purge|" + project + "|" + siteID + "|" + strings.Join(paths, "\n")))
	keyDigest := sha256.Sum256([]byte(actor + "|" + project + "|" + siteID + "|" + key))
	clientKey := "cdn.purge:" + hex.EncodeToString(keyDigest[:])
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return PurgeJob{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return PurgeJob{}, err
	}
	var jobID []byte
	var digestStored []byte
	var state string
	err = tx.QueryRowContext(ctx, `SELECT id,request_digest,state FROM jobs
 WHERE org_id=UNHEX(?) AND client_key=? FOR UPDATE`, projectAccess.orgID, []byte(clientKey)).Scan(&jobID, &digestStored, &state)
	if err == nil {
		if !bytesEqual(digestStored, digest[:]) {
			return PurgeJob{}, fmt.Errorf("purge idempotency key reuse: %w", ErrConflict)
		}
		job, loadErr := loadPurgeJobTx(ctx, tx, jobID)
		if loadErr == nil {
			_ = tx.Commit()
		}
		return job, loadErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PurgeJob{}, err
	}

	rows, err := tx.QueryContext(ctx, `SELECT machine_id FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id`, siteID)
	if err != nil {
		return PurgeJob{}, err
	}
	var machines [][]byte
	for rows.Next() {
		var machine []byte
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return PurgeJob{}, err
		}
		machines = append(machines, machine)
	}
	if err := rows.Close(); err != nil {
		return PurgeJob{}, err
	}
	if len(machines) == 0 {
		return PurgeJob{}, ruleError("site_not_placed", "站点尚未发布到任何 CDN 节点", ErrConflict)
	}
	for _, machine := range machines {
		var ok int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines WHERE id=? FOR UPDATE`, machine).Scan(&ok); err != nil {
			return PurgeJob{}, err
		}
	}
	var siteExists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`,
		siteID, project).Scan(&siteExists)
	if errors.Is(err, sql.ErrNoRows) {
		return PurgeJob{}, ErrNotFound
	}
	if err != nil {
		return PurgeJob{}, err
	}
	var generation uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0)+1 FROM cache_jobs
 WHERE site_id=UNHEX(?) AND action_key='purge'`, siteID).Scan(&generation); err != nil {
		return PurgeJob{}, err
	}
	if generation == 0 || generation == ^uint64(0) {
		return PurgeJob{}, ErrConflict
	}
	rows, err = tx.QueryContext(ctx, `SELECT machine_id FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id FOR UPDATE`, siteID)
	if err != nil {
		return PurgeJob{}, err
	}
	machines = machines[:0]
	for rows.Next() {
		var machine []byte
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return PurgeJob{}, err
		}
		machines = append(machines, machine)
	}
	if err := rows.Close(); err != nil {
		return PurgeJob{}, err
	}
	if len(machines) == 0 {
		return PurgeJob{}, ruleError("site_not_placed", "站点尚未发布到任何 CDN 节点", ErrConflict)
	}
	jobID, err = hex.DecodeString(mustUUID())
	if err != nil || len(jobID) != 16 {
		return PurgeJob{}, ErrInvalid
	}
	deadline := time.Now().UTC().Add(purgeReleaseWindow).Truncate(time.Second)
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,org_id,client_key,request_digest,state,deadline,project_id)
 VALUES(?,?,?,?, 'queued', ?,?)`, jobID, mustBytes16(projectAccess.orgID), []byte(clientKey), digest[:], deadline, mustBytes16(project))
	if err != nil {
		if isDuplicate(err) {
			return PurgeJob{}, fmt.Errorf("insert purge job: %w", err)
		}
		return PurgeJob{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cache_jobs(id,site_id,job_id,action_key,paths,generation,deadline)
 VALUES(?,?,?, 'purge', ?, ?, ?)`, mustBytes16(mustUUID()), mustBytes16(siteID), jobID, pathRaw, generation, deadline)
	if err != nil {
		return PurgeJob{}, err
	}
	for _, machine := range machines {
		published, err := s.amendPublishedSiteTx(ctx, tx, machine, siteID, func(site *artifact.Site) error {
			return compilePurgesTx(ctx, tx, site)
		})
		if err != nil {
			return PurgeJob{}, err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO cache_job_targets(job_id,assignment_id,revision,state) VALUES(?,?,?,'running')`, jobID, published.AssignmentID, published.Revision); err != nil {
			return PurgeJob{}, err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE jobs SET state='running' WHERE id=? AND state='queued'`, jobID); err != nil {
		return PurgeJob{}, err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.purge.create", siteID, digest[:]); err != nil {
		return PurgeJob{}, err
	}
	if err = tx.Commit(); err != nil {
		return PurgeJob{}, err
	}
	return PurgeJob{ID: hex.EncodeToString(jobID), State: "running", Generation: strconv.FormatUint(generation, 10),
		Paths: paths, Deadline: deadline.Format(time.RFC3339Nano)}, nil
}

// Automatic site changes reuse the authorized snapshot, including its expiry.
// Never promote pending tenant edits or extend a different site's lease.
func (s *Service) amendPublishedSiteTx(ctx context.Context, tx *sql.Tx, machine []byte, siteID string, amend func(*artifact.Site) error) (machinestream.PublishedCDN, error) {
	var zero machinestream.PublishedCDN
	var raw []byte
	var revision uint64
	var seconds uint32
	err := tx.QueryRowContext(ctx, `SELECT r.revision,r.cdn_manifest,r.renew_seconds FROM machines m JOIN assignments a ON a.machine_id=m.id
 JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 WHERE m.id=? AND a.module=3 AND a.retired_at IS NULL AND r.cdn_manifest IS NOT NULL
 AND r.expires_at>UTC_TIMESTAMP(6) AND (r.verified IS NULL OR r.verified=1) FOR UPDATE`, machine).Scan(&revision, &raw, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ruleError("release_unavailable", "节点尚无有效 CDN 发布", ErrConflict)
	}
	if err != nil {
		return zero, err
	}
	var manifest artifact.Manifest
	if proto.Unmarshal(raw, &manifest) != nil || manifest.GetCdn() == nil || manifest.GetDesired().GetRevision() != revision {
		return zero, ErrConflict
	}
	for _, site := range manifest.GetCdn().Sites {
		if hex.EncodeToString(site.Id) != siteID {
			continue
		}
		if amend != nil {
			if err = amend(site); err != nil {
				return zero, err
			}
		}
		plan := manifest.GetCdn()
		if err = s.retainAuthorizedTx(ctx, tx, machine, plan, false); err != nil {
			return zero, err
		}
		for _, retained := range plan.Sites {
			if retained == site {
				expires := machineDeadline(plan, time.UnixMilli(manifest.ExpiresAtMs))
				return storeLeasedTx(ctx, tx, machine, revision, plan, expires, seconds)
			}
		}
		return zero, ruleError("site_lease_unavailable", "站点授权已失效", ErrConflict)
	}
	return zero, ruleError("site_not_published", "当前节点的已发布版本中没有该站点", ErrConflict)
}

// Bound selectors, not jobs. If history overflows, fold the discarded
// generations into one all-path rule so retired objects never reappear.
func compilePurgesTx(ctx context.Context, tx *sql.Tx, site *artifact.Site) error {
	rows, err := tx.QueryContext(ctx, `SELECT generation,paths FROM cache_jobs WHERE site_id=? AND action_key='purge' ORDER BY generation DESC LIMIT 257`, site.Id)
	if err != nil {
		return err
	}
	defer rows.Close()
	site.Purges = nil
	seen := map[string]bool{}
	for n := 0; rows.Next(); n++ {
		var generation uint64
		var raw []byte
		if err := rows.Scan(&generation, &raw); err != nil {
			return err
		}
		var paths []string
		if json.Unmarshal(raw, &paths) != nil {
			return ErrInvalid
		}
		for _, policy := range paths {
			if n == 256 || len(site.Purges) == maxPurgePaths {
				if len(site.Purges) == maxPurgePaths {
					generation = site.Purges[maxPurgePaths-1].Generation
					site.Purges = site.Purges[:maxPurgePaths-1]
				}
				site.Purges = append(site.Purges, &artifact.PurgeRule{Generation: generation, Path: "/", Prefix: true})
				return nil
			}
			if !seen[policy] {
				seen[policy] = true
				site.Purges = append(site.Purges, &artifact.PurgeRule{Generation: generation, Path: strings.TrimSuffix(policy, "*"), Prefix: strings.HasSuffix(policy, "*")})
			}
			if policy == "/*" {
				return nil
			}
		}
	}
	return rows.Err()
}

func previousListenTx(ctx context.Context, tx *sql.Tx, machine []byte) (netip.AddrPort, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT cdn_manifest FROM cdn_releases
 WHERE machine_id=? AND cdn_manifest IS NOT NULL ORDER BY revision DESC LIMIT 1`, machine).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && len(raw) == 0 {
		return netip.AddrPort{}, ruleError("release_unavailable", "节点尚无可用 CDN 发布，不能自动清理", ErrConflict)
	}
	if err != nil {
		return netip.AddrPort{}, err
	}
	var manifest artifact.Manifest
	if proto.Unmarshal(raw, &manifest) != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid prior CDN manifest: %w", ErrConflict)
	}
	plan := manifest.GetCdn()
	if plan == nil || len(plan.Listeners) != 1 || plan.Listeners[0] == nil {
		return netip.AddrPort{}, fmt.Errorf("invalid prior CDN listener plan: %w", ErrConflict)
	}
	listener := plan.Listeners[0]
	addr, ok := netip.AddrFromSlice(listener.Address)
	if !ok || listener.Port == 0 || listener.Transport != artifact.Listener_TCP {
		return netip.AddrPort{}, fmt.Errorf("unsupported prior CDN listener: %w", ErrConflict)
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(listener.Port)), nil
}

func loadPurgeJobTx(ctx context.Context, tx *sql.Tx, jobID []byte) (PurgeJob, error) {
	var job PurgeJob
	var state, pathsRaw, deadline string
	var generation uint64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(j.id)),IF(j.state='running' AND j.deadline<=UTC_TIMESTAMP(6),'failed',j.state),c.generation,CAST(c.paths AS CHAR),
 DATE_FORMAT(c.deadline,'%Y-%m-%dT%H:%i:%s.%fZ') FROM jobs j JOIN cache_jobs c ON c.job_id=j.id
 WHERE j.id=? AND c.action_key='purge'`, jobID).Scan(&job.ID, &state, &generation, &pathsRaw, &deadline)
	if errors.Is(err, sql.ErrNoRows) {
		return PurgeJob{}, ErrNotFound
	}
	if err != nil {
		return PurgeJob{}, err
	}
	if json.Unmarshal([]byte(pathsRaw), &job.Paths) != nil {
		return PurgeJob{}, ErrInvalid
	}
	job.State, job.Generation, job.Deadline = state, strconv.FormatUint(generation, 10), deadline
	return job, nil
}

func mustUUID() string {
	id, err := newID()
	if err != nil {
		return "00000000000000000000000000000000"
	}
	return id
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var diff byte
	for index := range left {
		diff |= left[index] ^ right[index]
	}
	return diff == 0
}
