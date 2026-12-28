package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"slices"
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

// Each site has its own deadline. A shorter contract must never shorten
// service for the other tenants sharing this listener.
func siteDeadlineTx(ctx context.Context, tx *sql.Tx, site *artifact.Site) (time.Time, error) {
	var until time.Time
	err := tx.QueryRowContext(ctx, `SELECT LEAST(c.valid_until,k.not_after)
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN certificates k ON k.fingerprint=?
 WHERE e.id=? AND e.project_id=? AND e.kind='cdn' AND e.state='active'
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) AND k.not_after>UTC_TIMESTAMP(6)
 FOR UPDATE`, site.CertificateSha256, site.EntitlementId, site.ProjectId).Scan(&until)
	return until.UTC().Truncate(time.Millisecond), err
}

func machineDeadline(plan *artifact.CDNPlan, expires time.Time) time.Time {
	var latest int64
	for _, site := range plan.Sites {
		latest = max(latest, site.ServeUntilMs)
	}
	if latest > 0 && latest < expires.UnixMilli() {
		return time.UnixMilli(latest).UTC()
	}
	return expires.UTC().Truncate(time.Millisecond)
}

func publishLeasedTx(ctx context.Context, tx *sql.Tx, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time, seconds uint32) (machinestream.PublishedCDN, error) {
	for _, site := range plan.Sites {
		until, err := siteDeadlineTx(ctx, tx, site)
		if errors.Is(err, sql.ErrNoRows) {
			return machinestream.PublishedCDN{}, ruleError("site_lease_unavailable", "站点合同、权益或证书已失效", ErrConflict)
		}
		if err != nil {
			return machinestream.PublishedCDN{}, err
		}
		site.ServeUntilMs = until.UnixMilli()
	}
	return storeLeasedTx(ctx, tx, machine, base, plan, machineDeadline(plan, expires), seconds)
}

// Start from the approved payload. Only validity and the recipient envelope
// can change here. New origins, policies, hosts and placements require a
// separate operator publication. Losing authority removes just that site.
func (s *Service) retainAuthorizedTx(ctx context.Context, tx *sql.Tx, machine []byte, plan *artifact.CDNPlan, renew bool) error {
	retained := plan.Sites[:0]
	for _, site := range plan.Sites {
		if site.ServeUntilMs != 0 && site.ServeUntilMs <= time.Now().UnixMilli() {
			continue
		}
		var ok int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_placements p JOIN cdn_sites s ON s.id=p.site_id
 WHERE p.machine_id=? AND p.site_id=? AND p.cache_namespace=? AND s.enabled=TRUE
 AND s.project_id=? AND s.entitlement_id=? FOR UPDATE`, machine, site.Id, site.CacheNamespace, site.ProjectId, site.EntitlementId).Scan(&ok)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		siteID := hex.EncodeToString(site.Id)
		domains, err := loadDomains(ctx, tx, siteID)
		if err != nil {
			return err
		}
		hosts := sortedVerifiedDomains(domains)
		if slices.ContainsFunc(site.VerifiedHosts, func(host string) bool { return !slices.Contains(hosts, host) }) {
			continue
		}
		until, err := siteDeadlineTx(ctx, tx, site)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		fingerprint := hex.EncodeToString(site.CertificateSha256)
		valid, err := eligibleCertificateTx(ctx, tx, siteID, fingerprint)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !valid {
			continue
		}
		if err != nil {
			return err
		}
		if renew || site.ServeUntilMs == 0 || site.ServeUntilMs > until.UnixMilli() {
			site.ServeUntilMs = until.UnixMilli()
		}
		if len(site.SealedCertificateRef) > 0 {
			sealed, err := s.sealedCertificateForMachineTx(ctx, tx, hex.EncodeToString(machine), siteID, fingerprint, site.VerifiedHosts)
			if err != nil {
				return err
			}
			if len(sealed) == 0 {
				return ErrConflict
			}
			site.SealedCertificateRef = sealed
		}
		retained = append(retained, site)
	}
	plan.Sites = retained
	return nil
}

func storeLeasedTx(ctx context.Context, tx *sql.Tx, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time, seconds uint32) (machinestream.PublishedCDN, error) {
	result, err := machinestream.PublishCDNPlanTx(ctx, tx, machine, base, plan, expires)
	if err != nil || seconds == 0 || len(plan.Sites) == 0 {
		return result, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET renew_seconds=?,renew_at=expires_at-INTERVAL (LEAST(?,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),expires_at) DIV 3)) SECOND
 WHERE assignment_id=? AND revision=?`, seconds, seconds/3, result.AssignmentID, result.Revision)
	return result, err
}

func (s *Service) RunLeaseRenewals(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if err := s.renewDueLeases(ctx, 32); err != nil && ctx.Err() == nil {
			log.Print("CDN snapshot renewal deferred, check site eligibility and machine credentials")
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
	next := previous.GetCdn()
	deadlines := make([]int64, len(next.Sites))
	for i, site := range next.Sites {
		deadlines[i] = site.ServeUntilMs
	}
	if err = s.retainAuthorizedTx(ctx, tx, machine, next, true); err != nil {
		return err
	}
	expires := machineDeadline(next, time.Now().Add(time.Duration(seconds)*time.Second))
	if previous.ExpiresAtMs <= time.Now().UnixMilli() || len(deadlines) == 0 {
		return ErrConflict
	}
	unchanged := len(next.Sites) == len(deadlines)
	for i, site := range next.Sites {
		unchanged = unchanged && deadlines[i] == site.ServeUntilMs
	}
	if unchanged && expires.UnixMilli() == previous.ExpiresAtMs {
		// A contract-limited snapshot may have no extension available.
		// Revisit it in case a contract renews, without emitting a duplicate.
		_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET renew_at=UTC_TIMESTAMP(6)+INTERVAL 15 SECOND WHERE operation_id=?`, operation)
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	if _, err = storeLeasedTx(ctx, tx, machine, revision, next, expires, seconds); err != nil {
		return err
	}
	return tx.Commit()
}
