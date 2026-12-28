package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/machinestream"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

const minRenewSeconds = 60

func leaseKey(seconds uint32, renew bool) string {
	key := strconv.FormatUint(uint64(seconds), 10)
	if renew {
		key += "|renew"
	}
	return key
}

func renewSeconds(seconds uint32, renew bool) uint32 {
	if renew {
		return seconds
	}
	return 0
}

// A machine snapshot has one expiry shared by all of its sites. Recheck
// commercial authority under lock even for an existing placement.
func boundedExpiryTx(ctx context.Context, tx *sql.Tx, plan *artifact.CDNPlan, expires time.Time) (time.Time, error) {
	for _, site := range plan.Sites {
		var until time.Time
		err := tx.QueryRowContext(ctx, `SELECT LEAST(c.valid_until,k.not_after)
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN certificates k ON k.fingerprint=?
 WHERE e.id=? AND e.project_id=? AND e.kind='cdn' AND e.state='active'
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) AND k.not_after>UTC_TIMESTAMP(6)
 FOR UPDATE`, site.CertificateSha256, site.EntitlementId, site.ProjectId).Scan(&until)
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, ruleError("site_lease_unavailable", "站点合同、权益或证书已失效", ErrConflict)
		}
		if err != nil {
			return time.Time{}, err
		}
		if until.Before(expires) {
			expires = until
		}
	}
	return expires.UTC().Truncate(time.Millisecond), nil
}

func publishLeasedTx(ctx context.Context, tx *sql.Tx, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time, seconds uint32) (machinestream.PublishedCDN, error) {
	expires, err := boundedExpiryTx(ctx, tx, plan, expires)
	if err != nil {
		return machinestream.PublishedCDN{}, err
	}
	return storeLeasedTx(ctx, tx, machine, base, plan, expires, seconds)
}

func storeLeasedTx(ctx context.Context, tx *sql.Tx, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time, seconds uint32) (machinestream.PublishedCDN, error) {
	result, err := machinestream.PublishCDNPlanTx(ctx, tx, machine, base, plan, expires)
	if err != nil || seconds == 0 || len(plan.Sites) == 0 {
		return result, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET renew_seconds=?,renew_at=expires_at-INTERVAL ? SECOND
 WHERE assignment_id=? AND revision=?`, seconds, seconds/3, result.AssignmentID, result.Revision)
	return result, err
}

func (s *Service) RunLeaseRenewals(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.renewDueLeases(ctx, 32); err != nil && ctx.Err() == nil {
			log.Print("CDN snapshot renewal deferred, check pending changes and site eligibility")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) renewDueLeases(ctx context.Context, limit int) error {
	rows, err := s.db.QueryContext(ctx, `SELECT r.operation_id,r.machine_id FROM cdn_releases r
 JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.active_rev=r.revision
 JOIN machines m ON m.id=r.machine_id
 WHERE r.renew_at<=UTC_TIMESTAMP(6) AND r.expires_at>UTC_TIMESTAMP(6) AND r.verified=1
 AND r.cdn_manifest IS NOT NULL AND a.retired_at IS NULL AND m.lifecycle='online'
 ORDER BY r.renew_at,r.operation_id LIMIT ?`, limit)
	if err != nil {
		return err
	}
	type candidate struct{ operation, machine []byte }
	var due []candidate
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.operation, &item.machine); err != nil {
			rows.Close()
			return err
		}
		due = append(due, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	var failures error
	for _, item := range due {
		if err = s.renewLease(ctx, item.operation, item.machine); err != nil {
			// A failing site must not monopolize the first batch of due leases.
			_, retryErr := s.db.ExecContext(ctx, `UPDATE cdn_releases SET renew_at=UTC_TIMESTAMP(6)+INTERVAL 10 SECOND
 WHERE operation_id=? AND renew_at<=UTC_TIMESTAMP(6) AND cdn_manifest IS NOT NULL`, item.operation)
			failures = errors.Join(failures, err, retryErr)
		}
	}
	return failures
}

// Serialize with operators and other API replicas. Only the current, verified
// and still-live revision can authorize a successor. An expired or failed
// release needs an explicit publish, even when the machine comes back online.
func (s *Service) renewLease(ctx context.Context, operation, machine []byte) error {
	tx, err := s.begin(ctx, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	id := hex.EncodeToString(machine)
	state, capable, err := lockMachine(ctx, tx, id)
	if err != nil {
		return err
	}
	if state != "online" || !capable {
		return ErrConflict
	}
	var raw []byte
	var seconds uint32
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT r.cdn_manifest,r.renew_seconds,r.revision
 FROM assignments a JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 WHERE a.machine_id=? AND a.module=3 AND a.retired_at IS NULL AND a.active_rev=a.desired_rev
 AND r.operation_id=? AND r.verified=1 AND r.renew_seconds>0 AND r.renew_at<=UTC_TIMESTAMP(6)
 AND r.expires_at>UTC_TIMESTAMP(6) AND r.cdn_manifest IS NOT NULL FOR UPDATE`, machine, operation).Scan(&raw, &seconds, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var previous artifact.Manifest
	if proto.Unmarshal(raw, &previous) != nil || previous.GetCdn() == nil || previous.GetDesired().GetRevision() != revision ||
		!bytesEqual(previous.MachineId, machine) {
		return ErrConflict
	}
	listen, err := previousListenTx(ctx, tx, machine)
	if err != nil {
		return err
	}
	next, err := s.buildPlanTx(ctx, tx, id, listen)
	if err != nil {
		return err
	}
	prior := previous.GetCdn()
	if len(next.Sites) == 0 || len(next.Sites) != len(prior.Sites) {
		return ErrConflict
	}
	// Envelopes are randomized. Only re-seal a previously managed
	// certificate. Compare the fingerprint and every other plan field.
	for i, site := range next.Sites {
		if len(prior.Sites[i].SealedCertificateRef) > 0 && len(site.SealedCertificateRef) > 0 {
			prior.Sites[i].SealedCertificateRef = site.SealedCertificateRef
		}
	}
	if !proto.Equal(prior, next) {
		return ErrConflict
	}
	expires, err := boundedExpiryTx(ctx, tx, next, time.Now().Add(time.Duration(seconds)*time.Second))
	if err != nil {
		return err
	}
	if previous.ExpiresAtMs <= time.Now().UnixMilli() || expires.UnixMilli() <= previous.ExpiresAtMs {
		return ErrConflict
	}
	if _, err = storeLeasedTx(ctx, tx, machine, revision, next, expires, seconds); err != nil {
		return err
	}
	return tx.Commit()
}
