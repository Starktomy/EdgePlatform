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
	"edge.local/platform/contracts/policy"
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

// Start from the approved payload. Only validity, managed certificate
// rotation and the recipient envelope can change here. New origins, policies,
// hosts and placements require a separate operator publication. Losing
// authority removes just that site.
func (s *Service) retainAuthorizedTx(ctx context.Context, tx *sql.Tx, machine []byte, plan *artifact.CDNPlan, renew bool) error {
	listen, err := listenerFromPlan(plan)
	if err != nil {
		return err
	}
	retained := plan.Sites[:0]
	for _, site := range plan.Sites {
		// Old approvals cannot extend a prohibited destination. Withhold
		// only the affected site so other tenants can still renew.
		if !policy.ValidSiteOrigins(site, listen.Addr()) {
			continue
		}
		if site.ServeUntilMs != 0 && site.ServeUntilMs <= time.Now().UnixMilli() {
			continue
		}
		var placedFingerprint []byte
		err := tx.QueryRowContext(ctx, `SELECT p.certificate_sha256 FROM cdn_placements p JOIN cdn_sites s ON s.id=p.site_id
 WHERE p.machine_id=? AND p.site_id=? AND p.cache_namespace=? AND s.enabled=TRUE
 AND s.project_id=? AND s.entitlement_id=? FOR UPDATE`, machine, site.Id, site.CacheNamespace, site.ProjectId, site.EntitlementId).Scan(&placedFingerprint)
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
		// Issuance retires a managed binding before its delivery worker
		// publishes the replacement. A competing renewal or purge must not
		// interpret this gap as revocation and drop the site permanently.
		// Never apply a pending operator change to a placement here.
		if len(site.SealedCertificateRef) > 0 && !bytesEqual(placedFingerprint, site.CertificateSha256) {
			var replacing bool
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acme_orders o
 JOIN domain_claims d ON d.id=o.claim_id JOIN certificates c ON c.id=o.certificate_id
 JOIN certificate_bindings b ON b.claim_id=d.id AND b.certificate_id=c.id AND b.retired_at IS NULL
 WHERE o.state='issued' AND o.delivery_pending=TRUE AND d.site_id=? AND c.fingerprint=?
 AND c.project_id=? AND d.verified_at IS NOT NULL AND d.released_at IS NULL)`,
				site.Id, placedFingerprint, site.ProjectId).Scan(&replacing)
			if err != nil {
				return err
			}
			if replacing {
				site.CertificateSha256 = placedFingerprint
			}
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
	if err := verifyClusterListeners(ctx, tx, machine, plan); err != nil {
		return machinestream.PublishedCDN{}, err
	}
	// Old snapshots can outlive their cache jobs. Rebuild only the
	// outstanding work for this machine, including on automatic renewal.
	for _, site := range plan.Sites {
		if err := compilePrefetchesTx(ctx, tx, machine, site); err != nil {
			return machinestream.PublishedCDN{}, err
		}
	}
	result, err := machinestream.PublishCDNPlanTx(ctx, tx, machine, base, plan, expires)
	if err != nil || seconds == 0 || len(plan.Sites) == 0 {
		return result, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET renew_seconds=?,renew_at=expires_at-INTERVAL (LEAST(?,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),expires_at) DIV 3)) SECOND
 WHERE assignment_id=? AND revision=?`, seconds, seconds/3, result.AssignmentID, result.Revision)
	return result, err
}

func (s *Service) RunLeaseRenewals(ctx context.Context) {
	done := make(chan struct{})
	go func() { defer close(done); s.runDistributions(ctx) }()
	defer func() { <-done }()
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

// A replica may have crashed without taking its machines offline. Only a
// live session authenticated by the current credential authorizes renewal.
const liveSession = `
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest AND mc.auth_epoch=m.auth_epoch
 AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)`

func (s *Service) renewDueLeases(ctx context.Context, limit int) error {
	rows, err := s.db.QueryContext(ctx, `SELECT r.operation_id,r.machine_id FROM cdn_releases r
 JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.active_rev=r.revision
 JOIN machines m ON m.id=r.machine_id`+liveSession+`
 WHERE r.renew_at<=UTC_TIMESTAMP(6) AND r.expires_at>UTC_TIMESTAMP(6) AND r.verified=1
 AND r.cdn_manifest IS NOT NULL AND a.retired_at IS NULL AND m.lifecycle='online'
 AND JSON_CONTAINS(m.capabilities,'"cdn_https_v1"')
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
	// A different publisher may have taken this machine since the scan.
	// Skip contention rather than delaying unrelated machines in this batch.
	var locked int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines WHERE id=? AND lifecycle='online'
 AND JSON_CONTAINS(capabilities,'"cdn_https_v1"') FOR UPDATE SKIP LOCKED`, machine).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var raw []byte
	var seconds uint32
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT r.cdn_manifest,r.renew_seconds,r.revision
 FROM machines m`+liveSession+`
 JOIN assignments a ON a.machine_id=m.id JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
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
	fingerprints := make([][]byte, len(next.Sites))
	for i, site := range next.Sites {
		deadlines[i] = site.ServeUntilMs
		fingerprints[i] = site.CertificateSha256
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
		unchanged = unchanged && deadlines[i] == site.ServeUntilMs && bytesEqual(fingerprints[i], site.CertificateSha256)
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
	// Site locks and sealing may have consumed the remainder of the
	// heartbeat or snapshot lease. Recheck database time before commit.
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines m`+liveSession+`
 JOIN cdn_releases r ON r.machine_id=m.id WHERE m.id=? AND r.operation_id=? AND r.expires_at>UTC_TIMESTAMP(6)`, machine, operation).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}
