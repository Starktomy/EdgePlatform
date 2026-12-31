package machinestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"edge.local/platform/apps/api/internal/machineresources"
	"errors"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

var (
	ErrCDNConflict    = errors.New("CDN version conflict")
	ErrCDNUnavailable = errors.New("CDN machine unavailable")
	ErrCDNInvalid     = errors.New("invalid CDN manifest")
)

// PublishedCDN identifies the durable assignment and immutable revision
// created by one full-instance snapshot.
type PublishedCDN struct {
	AssignmentID []byte
	ResourceID   []byte
	Revision     uint64
}

// PublishCDNPlanTx persists a full CDN snapshot inside the caller's
// transaction. The caller must lock all site inputs used to build plan before
// calling this function and commit the transaction together with any audit or
// idempotency records.
func PublishCDNPlanTx(ctx context.Context, tx *sql.Tx, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time) (PublishedCDN, error) {
	if len(machine) != 16 || !policy.ValidCDNOrigins(plan) || !expires.After(time.Now()) || base == ^uint64(0) {
		return PublishedCDN{}, ErrCDNInvalid
	}
	// The Go encoder emits oneof fields last, while prost emits them by
	// tag number. Never send the redundant legacy origin (tag 20) along
	// with prefetch jobs (tag 21). Both runtimes must hash identical bytes.
	jobs := 0
	for _, site := range plan.Sites {
		if len(site.Prefetches) == 0 {
			continue
		}
		jobs += len(site.Prefetches)
		if jobs > 16 { // per-machine receipt limit
			return PublishedCDN{}, ErrCDNConflict
		}
		if origin := site.GetHttpOrigin(); origin != nil {
			if len(site.Origins) == 0 {
				site.Origins = []*artifact.CDNOrigin{origin}
			}
			site.Backend = nil
		}
	}
	var org []byte
	if err := tx.QueryRowContext(ctx, "SELECT org_id FROM machines WHERE id=? AND lifecycle IN ('enrolled','online','unknown') FOR UPDATE", machine).Scan(&org); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return PublishedCDN{}, ErrCDNUnavailable
		}
		return PublishedCDN{}, err
	}
	var assignment, resource []byte
	var revision uint64
	rows, err := tx.QueryContext(ctx, `SELECT id,resource_id,desired_rev FROM assignments
        WHERE machine_id=? AND module=3 AND retired_at IS NULL FOR UPDATE`, machine)
	if err != nil {
		return PublishedCDN{}, err
	}
	found := false
	for rows.Next() {
		if found {
			rows.Close()
			return PublishedCDN{}, ErrCDNConflict
		}
		if err := rows.Scan(&assignment, &resource, &revision); err != nil {
			rows.Close()
			return PublishedCDN{}, err
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return PublishedCDN{}, err
	}
	rows.Close()
	if revision != base || base == ^uint64(0) {
		return PublishedCDN{}, ErrCDNConflict
	}
	revision++
	if !found {
		assignment, resource = releaseID(), releaseID()
		_, err = tx.ExecContext(ctx, `INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state)
            VALUES(?,?,?,3,?,?,'planned')`, assignment, org, machine, resource, revision)
		if err != nil {
			return PublishedCDN{}, err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE assignments SET desired_rev=?,state=IF(active_rev=0,'preparing',state) WHERE id=?`, revision, assignment)
	if err != nil {
		return PublishedCDN{}, err
	}

	if err = machineresources.ReserveCDN(ctx, tx, machine, assignment, revision, plan); err != nil {
		if errors.Is(err, machineresources.ErrConflict) {
			return PublishedCDN{}, ErrCDNConflict
		}
		return PublishedCDN{}, err
	}
	wire := proto.MarshalOptions{Deterministic: true}
	raw, err := wire.Marshal(plan)
	if err != nil {
		return PublishedCDN{}, ErrCDNInvalid
	}
	content := sha256.Sum256(raw)
	target := &pb.Target{Module: pb.Module_CDN, ResourceId: resource, AssignmentId: assignment}
	version := &pb.Version{Target: target, Revision: revision, ContentSha256: content[:]}
	manifest, err := wire.Marshal(&artifact.Manifest{MachineId: machine, Desired: version, SchemaVersion: 1, ExpiresAtMs: expires.UnixMilli(), Payload: &artifact.Manifest_Cdn{Cdn: plan}})
	if err != nil || len(manifest) > 4<<20 {
		return PublishedCDN{}, ErrCDNInvalid
	}
	digest := sha256.Sum256(manifest)
	i := &pb.Instruction{OperationId: releaseID(), JobId: releaseID(), Desired: version,
		Phase: pb.Phase_APPLY, FullSnapshot: true, ArtifactId: releaseID(), ArtifactSha256: digest[:], ExecuteBeforeUnix: expires.Unix()}
	encoded, err := wire.Marshal(i)
	if err != nil {
		return PublishedCDN{}, ErrCDNInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,cdn_manifest,expires_at)
        VALUES(?,?,?,?,?,?,?,?)`, i.OperationId, machine, assignment, revision, i.ArtifactId, encoded, manifest, expires)
	if err != nil {
		return PublishedCDN{}, err
	}
	// Keep a non-secret ownership index for delayed usage after the manifest is retired.
	for _, site := range plan.Sites {
		if len(site.GetId()) != 16 || len(site.GetEntitlementId()) != 16 || len(site.GetProjectId()) != 16 {
			return PublishedCDN{}, ErrCDNInvalid
		}
		var until *time.Time
		if site.ServeUntilMs != 0 {
			deadline := time.UnixMilli(site.ServeUntilMs).UTC()
			if !deadline.After(time.Now()) {
				return PublishedCDN{}, ErrCDNInvalid
			}
			until = &deadline
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO cdn_release_sites(operation_id,site_id,project_id,entitlement_id,serve_until,site_revision)
 VALUES(?,?,?,?,?,?)`, i.OperationId, site.Id, site.ProjectId, site.EntitlementId, until, site.Revision); err != nil {
			return PublishedCDN{}, err
		}
	}
	var lastVerified uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0) FROM cdn_releases WHERE machine_id=? AND verified=1 AND cdn_manifest IS NOT NULL`, machine).Scan(&lastVerified); err != nil {
		return PublishedCDN{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET cdn_manifest=NULL,renew_at=NULL WHERE machine_id=? AND revision<? AND revision<>? AND cdn_manifest IS NOT NULL`, machine, revision, lastVerified); err != nil {
		return PublishedCDN{}, err
	}
	return PublishedCDN{AssignmentID: bytes.Clone(assignment), ResourceID: bytes.Clone(resource), Revision: revision}, nil
}

// PublishCDNRelease persists an already validated complete snapshot and
// returns the assignment created for it.
func PublishCDNRelease(ctx context.Context, db *sql.DB, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time) (PublishedCDN, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return PublishedCDN{}, err
	}
	defer tx.Rollback()
	published, err := PublishCDNPlanTx(ctx, tx, machine, base, plan, expires)
	if err != nil {
		return PublishedCDN{}, err
	}
	if err := tx.Commit(); err != nil {
		return PublishedCDN{}, err
	}
	return published, nil
}

// PublishDevelopmentCDN retains the operator CLI's revision-only signature.
func PublishDevelopmentCDN(ctx context.Context, db *sql.DB, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time) (uint64, error) {
	published, err := PublishCDNRelease(ctx, db, machine, base, plan, expires)
	return published.Revision, err
}

const cdnCandidate = ` FROM cdn_releases r
           JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.retired_at IS NULL
           WHERE r.machine_id=? AND r.revision>? AND r.cdn_manifest IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
           AND (r.verified IS NULL OR r.verified=1) AND COALESCE(r.error_code,'')=''`

// Check before dispatch as well as on download. Older agents interpret a
// rejected Fetch as a transport outage and would keep reconnecting, disrupting
// unrelated modules. Keep historical receipts intact. Only an already verified
// lease can authorize a filtered successor through the normal renewal path.
func validStoredCDN(data []byte) bool {
	var manifest artifact.Manifest
	return len(data) <= 4<<20 && proto.Unmarshal(data, &manifest) == nil && policy.ValidCDNOrigins(manifest.GetCdn())
}

func (s *Service) nextCDNRelease(ctx context.Context, c *session) (*pb.Instruction, error) {
	c.expirePending(time.Now().Unix())
	if c.cdnPending != nil {
		return nil, nil
	}
	var i pb.Instruction
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var raw, data, assignment, operation []byte
		var revision uint64
		err := tx.QueryRowContext(ctx, `SELECT r.instruction,r.cdn_manifest,r.assignment_id,r.operation_id,r.revision`+cdnCandidate+
			` ORDER BY r.revision DESC LIMIT 1 FOR UPDATE`, c.machine, c.cdnRevision).Scan(&raw, &data, &assignment, &operation, &revision)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !validStoredCDN(data) {
			if _, err := tx.ExecContext(ctx, `UPDATE cdn_releases SET error_code='cdn_origin_blocked',
 renew_at=IF(verified=1 AND renew_seconds>0,UTC_TIMESTAMP(6),NULL) WHERE operation_id=?`, operation); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE assignments SET state=IF(active_rev=0,'failed','degraded')
 WHERE id=? AND machine_id=? AND desired_rev=?`, assignment, c.machine, revision); err != nil {
				return err
			}
			return settleCacheJobs(ctx, tx, assignment, revision, false)
		}
		if err = proto.Unmarshal(raw, &i); err != nil {
			return err
		}
		if i.CoordinatorEpoch == 0 {
			i.CoordinatorEpoch = c.wire.Epoch
		}
		raw, err = proto.Marshal(&i)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET instruction=?,first_epoch=?,last_dispatch_epoch=? WHERE operation_id=?`, raw, i.CoordinatorEpoch, c.wire.Epoch, i.OperationId)
		return err
	})
	if err != nil || i.Desired == nil {
		return nil, err
	}
	c.cdnRevision = i.Desired.Revision
	c.cdnPending = &i
	return &i, nil
}

func (s *Service) CDNArtifact(ctx context.Context, machine, cert []byte, r *pb.ArtifactRequest) ([]byte, error) {
	w, t := r.GetSession(), r.GetTarget()
	if !policy.CDNTarget(t) || len(r.ArtifactId) != 16 || r.Offset != 0 || len(w.GetSessionId()) != 16 || w.Epoch == 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid CDN request")
	}
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT r.cdn_manifest FROM cdn_releases r
        JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.retired_at IS NULL
        JOIN machine_sessions s ON s.machine_id=r.machine_id AND s.epoch=r.last_dispatch_epoch
        JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.lifecycle='online'
        JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
        WHERE r.artifact_id=? AND r.machine_id=? AND r.assignment_id=? AND a.resource_id=? AND s.cert_digest=?
        AND s.session_id=? AND s.epoch=? AND s.owner_api=? AND r.cdn_manifest IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
        AND s.lease_until>UTC_TIMESTAMP(6) AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)`,
		r.ArtifactId, machine, t.AssignmentId, t.ResourceId, cert, w.SessionId, w.Epoch, s.owner).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "CDN artifact unavailable")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CDN artifact unavailable")
	}
	// Stored manifests can predate the current origin policy. Revalidate on
	// fetch as well, including during a mixed-version node upgrade.
	if !validStoredCDN(data) {
		return nil, status.Error(codes.FailedPrecondition, "CDN artifact unavailable")
	}
	return data, nil
}

func (s *Service) cdnReceipt(ctx context.Context, c *session, r *pb.Result) (*pb.ControlFrame, error) {
	if !c.cdn || len(r.GetReceiptId()) != 16 {
		return nil, status.Error(codes.InvalidArgument, "unexpected CDN result")
	}
	ack := &pb.ReceiptAck{ReceiptId: r.ReceiptId, Disposition: pb.Disposition_QUARANTINE}
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var raw, manifestRaw, stored, previous []byte
		var first, last, seen uint64
		var expired bool
		err := tx.QueryRowContext(ctx, `SELECT instruction,cdn_manifest,first_epoch,last_dispatch_epoch,receipt_id,result_digest,
        COALESCE(executed_under_epoch,0),expires_at<=UTC_TIMESTAMP(6)
        FROM cdn_releases WHERE operation_id=? AND machine_id=? AND first_epoch IS NOT NULL FOR UPDATE`, r.OperationId, c.machine).
			Scan(&raw, &manifestRaw, &first, &last, &stored, &previous, &seen, &expired)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var i pb.Instruction
		if err = proto.Unmarshal(raw, &i); err != nil {
			return err
		}
		if !policy.ValidCDNReceipt(r, &i) ||
			r.ExecutedUnderEpoch < first || r.ExecutedUnderEpoch > last || last > c.wire.Epoch {
			return nil
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(encoded)
		if bytes.Equal(stored, r.ReceiptId) {
			if bytes.Equal(digest[:], previous) {
				ack.Disposition = pb.Disposition_DUPLICATE
			}
			return nil
		}
		// A receipt replayed after an upgrade cannot reactivate a snapshot
		// that has since lost permission to reach its origins.
		if len(manifestRaw) == 0 || !validStoredCDN(manifestRaw) {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return nil
		}
		if !validPrefetchReceipt(r, manifestRaw) || seen == r.ExecutedUnderEpoch {
			return nil
		}
		if seen > r.ExecutedUnderEpoch || expired {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return nil
		}
		ok := r.State == pb.ResultState_VERIFIED
		_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET receipt_id=?,result_digest=?,verified=?,error_code=?,executed_under_epoch=?,received_at=UTC_TIMESTAMP(6) WHERE operation_id=?`,
			r.ReceiptId, digest[:], ok, r.ErrorCode, r.ExecutedUnderEpoch, r.OperationId)
		if err != nil {
			return err
		}
		if err = updateCDNSiteVersionReceipts(ctx, tx, r.OperationId, ok); err != nil {
			return err
		}
		v := i.Desired
		_, err = tx.ExecContext(ctx, `UPDATE assignments SET state=IF(?, 'active', IF(active_rev=0,'failed','degraded')),
            active_rev=IF(?,?,active_rev),active_digest=IF(?,?,active_digest)
            WHERE id=? AND machine_id=? AND desired_rev=? AND retired_at IS NULL`,
			ok, ok, v.Revision, ok, v.ContentSha256, v.Target.AssignmentId, c.machine, v.Revision)
		if err != nil {
			return err
		}
		if err = machineresources.Settle(ctx, tx, v, ok); err != nil {
			return err
		}
		if err = settleCacheJobs(ctx, tx, v.Target.AssignmentId, v.Revision, ok); err != nil {
			return err
		}
		if ok {
			if err = settlePrefetchJobs(ctx, tx, v.Target.AssignmentId, r.Prefetches); err != nil {
				return err
			}
		}
		ack.Disposition = pb.Disposition_STORED
		return nil
	})
	if err != nil {
		var duplicate *mysql.MySQLError
		if !errors.As(err, &duplicate) || duplicate.Number != 1062 {
			return nil, err
		}
		ack.Disposition = pb.Disposition_QUARANTINE
	}
	if c.cdnPending != nil && bytes.Equal(c.cdnPending.OperationId, r.OperationId) && ack.Disposition != pb.Disposition_QUARANTINE {
		c.cdnPending = nil
	}
	return &pb.ControlFrame{Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}, nil
}

// updateCDNSiteVersionReceipts keeps the immutable configuration content while
// advancing its operational state from actual node acknowledgements.
func updateCDNSiteVersionReceipts(ctx context.Context, tx *sql.Tx, operation []byte, verified bool) error {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT cdn_manifest FROM cdn_releases WHERE operation_id=?`, operation).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || err == nil && len(raw) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	var manifest artifact.Manifest
	if proto.Unmarshal(raw, &manifest) != nil {
		return ErrCDNInvalid
	}
	plan := manifest.GetCdn()
	if plan == nil {
		return nil
	}
	state := "published"
	query := `UPDATE site_versions SET state=? WHERE site_id=? AND revision=? AND state IN ('draft','pending','failed')`
	if !verified {
		state = "failed"
		query = `UPDATE site_versions SET state=? WHERE site_id=? AND revision=? AND state IN ('draft','pending')`
	}
	for _, site := range plan.Sites {
		if len(site.Id) != 16 {
			return ErrCDNInvalid
		}
		if _, err := tx.ExecContext(ctx, query, state, site.Id, site.Revision); err != nil {
			return err
		}
	}
	return nil
}

// A newer full snapshot carries all previous purge generations. Settle only
// after each targeted assignment has acknowledged a covering revision.
func settleCacheJobs(ctx context.Context, tx *sql.Tx, assignment []byte, revision uint64, verified bool) error {
	rows, err := tx.QueryContext(ctx, `SELECT t.job_id,c.action_key FROM cache_job_targets t
 JOIN cache_jobs c ON c.job_id=t.job_id
 WHERE t.assignment_id=? AND t.revision<=? AND t.state='running' ORDER BY t.job_id`, assignment, revision)
	if err != nil {
		return err
	}
	var jobs [][]byte
	for rows.Next() {
		var id []byte
		var action string
		if err = rows.Scan(&id, &action); err != nil {
			rows.Close()
			return err
		}
		if verified && action == "prefetch" {
			continue
		}
		jobs = append(jobs, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err = rows.Close(); err != nil {
		return err
	}
	for _, id := range jobs {
		var state string
		if err = tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE id=? FOR UPDATE", id).Scan(&state); err != nil {
			return err
		}
		if state != "running" {
			continue
		}
		if _, err = tx.ExecContext(ctx, `UPDATE cache_job_targets SET state=IF(?,'completed','failed') WHERE job_id=? AND assignment_id=? AND state='running'`, verified, id, assignment); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE jobs SET state=CASE WHEN deadline<=UTC_TIMESTAMP(6) OR ?=0 THEN 'failed'
 WHEN NOT EXISTS(SELECT 1 FROM cache_job_targets WHERE job_id=? AND state<>'completed') THEN 'completed'
 ELSE 'running' END WHERE id=?`, verified, id, id); err != nil {
			return err
		}
	}
	return nil
}

func validPrefetchReceipt(r *pb.Result, manifestRaw []byte) bool {
	if r.State != pb.ResultState_VERIFIED {
		return len(r.Prefetches) == 0
	}
	if len(manifestRaw) == 0 {
		return len(r.Prefetches) == 0
	}
	var manifest artifact.Manifest
	if proto.Unmarshal(manifestRaw, &manifest) != nil || manifest.GetCdn() == nil {
		return false
	}
	expected := make(map[string]bool)
	for _, site := range manifest.GetCdn().Sites {
		for _, rule := range site.GetPrefetches() {
			if len(rule.JobId) != 16 || expected[string(rule.JobId)] {
				return false
			}
			expected[string(rule.JobId)] = true
		}
	}
	if len(expected) != len(r.Prefetches) {
		return false
	}
	for _, result := range r.Prefetches {
		if !expected[string(result.JobId)] {
			return false
		}
		delete(expected, string(result.JobId))
	}
	return len(expected) == 0
}

// Prefetch receipt reports are independent from configuration success: a
// missing origin path fails its cache job without discarding a valid snapshot.
func settlePrefetchJobs(ctx context.Context, tx *sql.Tx, assignment []byte, results []*pb.PrefetchResult) error {
	for _, result := range results {
		// Reconnecting a worker can produce a new receipt for the same
		// snapshot under a later epoch. Never reopen a terminal target.
		var jobState string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM jobs WHERE id=? FOR UPDATE", result.JobId).Scan(&jobState); err != nil {
			return err
		}
		if jobState != "running" {
			continue
		}
		state := "failed"
		if result.Completed {
			state = "completed"
		}
		update, err := tx.ExecContext(ctx, `UPDATE cache_job_targets SET state=?
 WHERE job_id=? AND assignment_id=? AND state='running'`,
			state, result.JobId, assignment)
		if err != nil {
			return err
		}
		affected, err := update.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			continue
		}
		if _, err = tx.ExecContext(ctx, `UPDATE jobs SET state=CASE
 WHEN deadline<=UTC_TIMESTAMP(6) OR EXISTS(SELECT 1 FROM cache_job_targets WHERE job_id=? AND state='failed') THEN 'failed'
 WHEN NOT EXISTS(SELECT 1 FROM cache_job_targets WHERE job_id=? AND state<>'completed') THEN 'completed'
 ELSE 'running' END WHERE id=?`, result.JobId, result.JobId, result.JobId); err != nil {
			return err
		}
	}
	return nil
}
