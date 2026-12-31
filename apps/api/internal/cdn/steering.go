package cdn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

const (
	maxSteeringBatch            = 64
	steeringConcurrency         = 2
	steeringProviderConcurrency = 8
)

type SteeringConfig struct {
	GeoRules     []GeoRule `json:"geo_rules,omitempty"`
	ConnectionID string    `json:"connection_id"`
	TTLSeconds   uint32    `json:"ttl_seconds"`
}

type SteeringRecord struct {
	Rule   *GeoRule `json:"geo_rule,omitempty"`
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

type SteeringClaim struct {
	GeoRules   []GeoRule        `json:"geo_rules,omitempty"`
	ClaimID    string           `json:"claim_id"`
	Domain     string           `json:"domain"`
	Connection string           `json:"connection_id,omitempty"`
	TTLSeconds uint32           `json:"ttl_seconds,omitempty"`
	State      string           `json:"state"`
	ErrorCode  string           `json:"error_code,omitempty"`
	CheckedAt  string           `json:"checked_at,omitempty"`
	AppliedAt  string           `json:"applied_at,omitempty"`
	Desired    []SteeringRecord `json:"desired"`
}

type SteeringView struct {
	SiteID       string          `json:"site_id"`
	ReadyRegions []string        `json:"ready_regions"`
	GeneratedAt  string          `json:"generated_at"`
	Claims       []SteeringClaim `json:"claims"`
}

type steeringEndpoints struct {
	byRegion map[string]map[string][]string
	regions  []string
	byHost   map[string][]string
}

type steeringPolicy struct {
	lease                                         string
	staged                                        bool
	rules, managed                                []GeoRule
	version                                       uint64
	claim, domain, site, project, org, connection string
	zone, provider, connectionState               string
	ttl                                           uint32
	sealed                                        []byte
	digest                                        []byte
	deleting                                      bool
	state, errorCode, checkedAt, appliedAt        string
}

type steeringQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Service) Steering(ctx context.Context, actor, project, site string) (SteeringView, error) {
	if !validID(actor) || !validID(project) || !validID(site) {
		return SteeringView{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return SteeringView{}, err
	}
	defer tx.Rollback()
	if _, err = authorizeProject(ctx, tx, actor, project, false); err != nil {
		return SteeringView{}, err
	}
	if err = requireSiteProjectTx(ctx, tx, project, site); err != nil {
		return SteeringView{}, err
	}
	return steeringView(ctx, tx, site)
}

func (s *Service) ConfigureSteering(ctx context.Context, actor, project, site, claim, key string, input SteeringConfig) (string, error) {
	if !validID(actor) || !validID(project) || !validID(site) || !validID(claim) || !validKey(key) ||
		!validID(input.ConnectionID) || input.TTLSeconds < 30 || input.TTLSeconds > 86400 {
		return "", ErrInvalid
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	digestInput, _ := json.Marshal(struct {
		Site       string    `json:"site"`
		Claim      string    `json:"claim"`
		Connection string    `json:"connection"`
		TTL        uint32    `json:"ttl"`
		Rules      []GeoRule `json:"geo_rules,omitempty"`
	}{site, claim, input.ConnectionID, input.TTLSeconds, input.GeoRules})
	digest := sha256.Sum256(append([]byte("cdn.steering.configure|"), digestInput...))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return "", err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return "", err
	}
	if err = requireSiteProjectTx(ctx, tx, project, site); err != nil {
		return "", err
	}
	replayed, result, err := idempotency(ctx, tx, actor, project, "cdn.steering.configure", key, digest, true)
	if err != nil {
		return "", err
	}
	if replayed {
		if len(result) != 16 {
			return "", ErrConflict
		}
		if err = tx.Commit(); err != nil {
			return "", err
		}
		return hex.EncodeToString(result), nil
	}
	var domain string
	err = tx.QueryRowContext(ctx, `SELECT CAST(canonical_name AS CHAR) FROM domain_claims
 WHERE id=UNHEX(?) AND site_id=UNHEX(?) AND verified_at IS NOT NULL AND released_at IS NULL FOR UPDATE`, claim, site).Scan(&domain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	var zone, state, provider string
	err = tx.QueryRowContext(ctx, `SELECT zone,state,provider FROM dns_connections
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`, input.ConnectionID, project).Scan(&zone, &state, &provider)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if state != "valid" || !withinDNSZone(domain, zone) {
		return "", ruleError("dns_connection_ineligible", "DNS 区域不包含该域名或连接不可用", ErrConflict)
	}
	if err = validateGeoRules(provider, input.GeoRules); err != nil {
		return "", err
	}
	if err = checkGeoRegions(ctx, tx, site, input.GeoRules); err != nil {
		return "", err
	}
	rulesJSON, err := json.Marshal(input.GeoRules)
	if err != nil {
		return "", ErrInvalid
	}
	var busy bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dns_changes WHERE claim_id=UNHEX(?)
 AND state='pending' AND record_type IN ('A','AAAA','CNAME') AND lease_until>UTC_TIMESTAMP(6))`, claim).Scan(&busy); err != nil {
		return "", err
	}
	if busy {
		return "", ruleError("dns_change_pending", "手动 DNS 更新正在执行，请稍后重试", ErrConflict)
	}
	var existingConnection string
	var deleting bool
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(connection_id)),deleting FROM cdn_steering_policies
 WHERE claim_id=UNHEX(?) FOR UPDATE`, claim).Scan(&existingConnection, &deleting)
	switch {
	case err == nil && existingConnection != input.ConnectionID:
		return "", ruleError("steering_connection_immutable", "请先停用当前调度并清理记录，再更换 DNS 连接", ErrConflict)
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return "", err
	}
	if err == nil && deleting {
		return "", ruleError("steering_disabling", "请先完成当前 DNS 清理，再重新启用自动调度", ErrConflict)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_steering_policies
 (claim_id,connection_id,ttl_seconds,geo_rules,state,created_at,updated_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,'pending',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))
 ON DUPLICATE KEY UPDATE connection_id=VALUES(connection_id),ttl_seconds=VALUES(ttl_seconds),
 geo_rules=VALUES(geo_rules),config_version=config_version+1,
 state='pending',error_code=NULL,
 updated_at=UTC_TIMESTAMP(6)`, claim, input.ConnectionID, input.TTLSeconds, rulesJSON)
	if err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.steering.configure", claim, digest[:]); err != nil {
		return "", err
	}
	if err = saveIdempotency(ctx, tx, actor, project, "cdn.steering.configure", key, digest, mustBytes16(claim)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return claim, nil
}

func (s *Service) DisableSteering(ctx context.Context, actor, project, site, claim, key string) (string, error) {
	if !validID(actor) || !validID(project) || !validID(site) || !validID(claim) || !validKey(key) {
		return "", ErrInvalid
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	digest := sha256.Sum256([]byte("cdn.steering.disable|" + project + "|" + site + "|" + claim))
	err := func() error {
		tx, err := s.begin(ctx, true)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		access, err := authorizeProject(ctx, tx, actor, project, true)
		if err != nil {
			return err
		}
		if err = lockActor(ctx, tx, actor); err != nil {
			return err
		}
		replayed, _, err := idempotency(ctx, tx, actor, project, "cdn.steering.disable", key, digest, true)
		if err != nil {
			return err
		}
		policy, err := loadSteeringPolicy(ctx, tx, claim)
		if replayed && (errors.Is(err, sql.ErrNoRows) || err == nil && !policy.deleting) {
			// An old retry must never remove a newly configured policy.
			return nil
		}
		if errors.Is(err, sql.ErrNoRows) || err == nil && (policy.project != project || policy.site != site) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !replayed {
			if _, err = tx.ExecContext(ctx, `UPDATE cdn_steering_policies SET deleting=TRUE,config_version=config_version+1,desired_digest=NULL,
 state='pending',error_code=NULL,updated_at=UTC_TIMESTAMP(6) WHERE claim_id=UNHEX(?)`, claim); err != nil {
				return err
			}
			if err = recordAudit(ctx, tx, access.orgID, actor, "cdn.steering.disable", claim, digest[:]); err != nil {
				return err
			}
			if err = saveIdempotency(ctx, tx, actor, project, "cdn.steering.disable", key, digest, mustBytes16(claim)); err != nil {
				return err
			}
		}
		// Commit the authorized removal before calling either DNS API.
		// A different replica may finish it after an interrupted response.
		if err = tx.Commit(); err != nil {
			return err
		}
		_, err = s.reconcileSteering(ctx, claim)
		return err
	}()
	if err != nil {
		return "", err
	}
	return claim, nil
}

func (s *Service) ReconcileSteering(ctx context.Context, actor, project, site, claim string) (SteeringClaim, error) {
	if !validID(actor) || !validID(project) || !validID(site) || !validID(claim) {
		return SteeringClaim{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return SteeringClaim{}, err
	}
	if _, err = authorizeProject(ctx, tx, actor, project, true); err != nil {
		tx.Rollback()
		return SteeringClaim{}, err
	}
	if err = requireSiteProjectTx(ctx, tx, project, site); err != nil {
		tx.Rollback()
		return SteeringClaim{}, err
	}
	policy, err := loadSteeringPolicy(ctx, tx, claim)
	tx.Rollback()
	if errors.Is(err, sql.ErrNoRows) || err == nil && (policy.project != project || policy.site != site) {
		return SteeringClaim{}, ErrNotFound
	}
	if err != nil {
		return SteeringClaim{}, err
	}
	if policy.deleting {
		return SteeringClaim{}, ErrConflict
	}
	_, err = s.reconcileSteering(ctx, claim)
	if err != nil {
		return SteeringClaim{}, err
	}
	return s.steeringClaim(ctx, s.db, claim)
}

func (s *Service) RunSteering(ctx context.Context, interval time.Duration) {
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var running sync.Map
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		batches, err := s.steeringBatchesDue(ctx, maxSteeringBatch)
		if err != nil && ctx.Err() == nil {
			log.Print("CDN DNS steering queue unavailable")
		}
		// A slow provider can outlive this tick. Do not queue another
		// batch for it or delay the next tick for other providers.
		for provider, claims := range batches {
			if _, busy := running.LoadOrStore(provider, struct{}{}); busy {
				continue
			}
			workers.Go(func() {
				defer running.Delete(provider)
				if err := s.reconcileSteeringBatch(ctx, claims, interval); err != nil && ctx.Err() == nil {
					log.Print("CDN DNS steering deferred by provider or database availability")
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) steeringBatchesDue(ctx context.Context, limit int) (map[string][]string, error) {
	if limit < 1 || limit > maxSteeringBatch {
		return nil, ErrInvalid
	}
	// Interleave providers and connections before LIMIT. One slow tenant
	// connection can use spare capacity without starving other tenants.
	rows, err := s.db.QueryContext(ctx, `SELECT LOWER(HEX(p.claim_id)),CONCAT(c.provider,':',LOWER(HEX(c.id)))
 FROM cdn_steering_policies p JOIN dns_connections c ON c.id=p.connection_id
 WHERE (p.lease_until IS NULL OR p.lease_until<=UTC_TIMESTAMP(6))
 AND (p.deleting=TRUE OR p.checked_at IS NULL OR p.checked_at<=UTC_TIMESTAMP(6)-INTERVAL 15 SECOND)
 ORDER BY ROW_NUMBER() OVER (PARTITION BY c.provider,c.id ORDER BY p.checked_at,p.claim_id),
          p.checked_at,p.claim_id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	batches := make(map[string][]string)
	for rows.Next() {
		var claim, provider string
		if err = rows.Scan(&claim, &provider); err != nil {
			return nil, err
		}
		batches[provider] = append(batches[provider], claim)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return batches, nil
}

func (s *Service) reconcileSteeringBatch(ctx context.Context, claims []string, interval time.Duration) error {
	// Finish work already leased but refresh the selection on the next
	// tick instead of spending many timeouts draining a stale batch.
	until := time.Now().Add(interval)
	jobs := make(chan string, len(claims))
	for _, claim := range claims {
		jobs <- claim
	}
	close(jobs)
	var workers sync.WaitGroup
	var failures [steeringConcurrency]error
	for i := range min(len(claims), steeringConcurrency) {
		workers.Go(func() {
			for claim := range jobs {
				if ctx.Err() != nil || time.Now().After(until) {
					return
				}
				if _, err := s.reconcileSteering(ctx, claim); err != nil {
					failures[i] = errors.Join(failures[i], err)
				}
			}
		})
	}
	workers.Wait()
	return errors.Join(failures[:]...)
}

// Do not pin a sql.Conn while waiting for DNS. The external call has a
// shorter deadline than the lease. Every mutation checks owner and version.
func (s *Service) reconcileSteering(ctx context.Context, claim string) (string, error) {
	policy, err := loadSteeringPolicy(ctx, s.db, claim)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	connGate, _ := s.dnsSlots.LoadOrStore(policy.provider+":"+policy.connection, make(chan struct{}, steeringConcurrency))
	connSlots := connGate.(chan struct{})
	select {
	case connSlots <- struct{}{}:
		defer func() { <-connSlots }()
	default:
		return "", ErrConflict
	}
	provGate, _ := s.dnsSlots.LoadOrStore("provider:"+policy.provider, make(chan struct{}, steeringProviderConcurrency))
	provSlots := provGate.(chan struct{})
	select {
	case provSlots <- struct{}{}:
		defer func() { <-provSlots }()
	default:
		return "", ErrConflict
	}
	lease, err := newID()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	conn := s.db
	acquired, err := conn.ExecContext(ctx, `UPDATE cdn_steering_policies
 SET lease_id=UNHEX(?),lease_until=UTC_TIMESTAMP(6)+INTERVAL 45 SECOND
 WHERE claim_id=UNHEX(?) AND config_version=? AND (lease_until IS NULL OR lease_until<=UTC_TIMESTAMP(6))`, lease, claim, policy.version)
	if err != nil {
		return "", err
	}
	if n, err := acquired.RowsAffected(); err != nil || n != 1 {
		return "", ErrConflict
	}
	defer func() {
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(release, `UPDATE cdn_steering_policies SET lease_id=NULL,lease_until=NULL
 WHERE claim_id=UNHEX(?) AND lease_id=UNHEX(?)`, claim, lease); err != nil {
			log.Print("CDN steering lease will expire before retry")
		}
	}()
	// Another owner may have finished between the initial read and claim.
	policy, err = loadSteeringPolicy(ctx, conn, claim)
	if err != nil {
		return "", err
	}
	if policy.lease != lease {
		return "", ErrConflict
	}
	if policy.connectionState != "valid" || !withinDNSZone(policy.domain, policy.zone) {
		return "", s.failSteering(ctx, conn, policy, "dns_connection_ineligible")
	}
	if policy.deleting {
		return "", s.finishSteeringRemoval(ctx, conn, policy)
	}
	endpoints, err := readySteeringEndpoints(ctx, conn, policy.site)
	if err != nil {
		return "", s.failSteering(ctx, conn, policy, "health_unavailable")
	}
	records := geographicRecords(policy.domain, policy.rules, endpoints)
	digest, err := steeringDigest(policy, records)
	if err != nil {
		return "", s.failSteering(ctx, conn, policy, "invalid_plan")
	}
	state := "active"
	if len(endpoints.byHost[policy.domain]) == 0 {
		state = "degraded"
	}
	for _, rule := range policy.rules {
		if len(endpoints.byRegion[policy.domain][rule.Region]) == 0 {
			state = "degraded"
		}
	}
	if bytes.Equal(policy.digest, digest[:]) {
		_, err = conn.ExecContext(ctx, `UPDATE cdn_steering_policies SET state=?,error_code=NULL,
 checked_at=UTC_TIMESTAMP(6),updated_at=UTC_TIMESTAMP(6) WHERE claim_id=UNHEX(?) AND config_version=? AND lease_id=UNHEX(?) AND lease_until>UTC_TIMESTAMP(6)`, state, claim, policy.version, policy.lease)
		return state, err
	}
	provider, err := s.steeringProvider(policy)
	if err != nil {
		return "", s.failSteering(ctx, conn, policy, "provider_unavailable")
	}
	// Remember every possibly published selector before the first provider
	// call. A competing configuration must not lose the cleanup list.
	managed := mergeGeoRules(policy.rules, policy.managed)
	if len(managed) > 4*maxGeoRules {
		return "", s.failSteering(ctx, conn, policy, "cleanup_required")
	}
	managedJSON, err := json.Marshal(managed)
	if err != nil {
		return "", err
	}
	res, err := conn.ExecContext(ctx, `UPDATE cdn_steering_policies
 SET desired_digest=NULL,managed_rules=?,state='pending',updated_at=UTC_TIMESTAMP(6)
 WHERE claim_id=UNHEX(?) AND config_version=? AND lease_id=UNHEX(?) AND lease_until>UTC_TIMESTAMP(6)`, managedJSON, claim, policy.version, policy.lease)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", ErrConflict
	}
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = applySteering(callCtx, provider, policy, records)
	cancel()
	if err != nil {
		return "", s.failSteering(ctx, conn, policy, "dns_update_failed")
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if res, err = tx.ExecContext(ctx, `UPDATE cdn_steering_policies SET desired_digest=?,managed_rules=geo_rules,state=?,error_code=NULL,
 checked_at=UTC_TIMESTAMP(6),applied_at=UTC_TIMESTAMP(6),updated_at=UTC_TIMESTAMP(6) WHERE claim_id=UNHEX(?) AND config_version=? AND lease_id=UNHEX(?) AND lease_until>UTC_TIMESTAMP(6)`,
		digest[:], state, claim, policy.version, policy.lease); err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", ErrConflict
	}
	if err = recordSystemAudit(ctx, tx, policy.org, "cdn.steering.apply", claim, digest[:]); err != nil {
		return "", err
	}
	return state, tx.Commit()
}

func (s *Service) finishSteeringRemoval(ctx context.Context, conn *sql.DB, policy steeringPolicy) error {
	if policy.staged {
		if err := s.withdrawSteeringRecords(ctx, conn, policy); err != nil {
			return err
		}
	}
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `DELETE FROM cdn_steering_policies
 WHERE claim_id=UNHEX(?) AND connection_id=UNHEX(?) AND deleting=TRUE AND config_version=? AND lease_id=UNHEX(?) AND lease_until>UTC_TIMESTAMP(6)`, policy.claim, policy.connection, policy.version, policy.lease)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrConflict
	}
	digest := sha256.Sum256([]byte("cdn.steering.removed|" + policy.claim + "|" + policy.connection))
	if err = recordSystemAudit(ctx, tx, policy.org, "cdn.steering.removed", policy.claim, digest[:]); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) steeringProvider(policy steeringPolicy) (dnsProvider, error) {
	credentials, err := s.openDNS(mustBytes16(policy.connection), policy.sealed)
	if err != nil {
		return nil, err
	}
	return s.providers(policy.provider, policy.zone, credentials)
}

func (s *Service) failSteering(ctx context.Context, conn *sql.DB, policy steeringPolicy, code string) error {
	_, updateErr := conn.ExecContext(ctx, `UPDATE cdn_steering_policies SET desired_digest=NULL,state='failed',error_code=?,
 checked_at=UTC_TIMESTAMP(6),updated_at=UTC_TIMESTAMP(6) WHERE claim_id=UNHEX(?) AND config_version=? AND lease_id=UNHEX(?) AND lease_until>UTC_TIMESTAMP(6)`, code, policy.claim, policy.version, policy.lease)
	return errors.Join(ruleError(code, "CDN DNS 调度更新失败，将自动重试", ErrConflict), updateErr)
}

func recordSystemAudit(ctx context.Context, tx *sql.Tx, org, action, resource string, digest []byte) error {
	id, err := newID()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),'system:cdn-steering',?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		id, org, action, resource, auditRequestID(ctx), digest)
	return err
}

func (s *Service) withdrawSteeringRecords(ctx context.Context, conn *sql.DB, policy steeringPolicy) error {
	provider, err := s.steeringProvider(policy)
	if err != nil {
		_ = s.failSteering(ctx, conn, policy, "provider_unavailable")
		return ErrConflict
	}
	callCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Only remove scopes that were actually staged for this domain.
	policy.rules = policy.managed
	if err = applySteering(callCtx, provider, policy, geographicRecords(policy.domain, policy.rules, steeringEndpoints{})); err != nil {
		_ = s.failSteering(ctx, conn, policy, "dns_update_failed")
		return ruleError("dns_update_failed", "停止自动调度前需要清理 DNS 记录，请稍后重试", ErrConflict)
	}
	return nil
}

func loadSteeringPolicy(ctx context.Context, db steeringQueryer, claim string) (steeringPolicy, error) {
	var policy steeringPolicy
	var sealed, digest, rawRules, rawManaged []byte
	err := db.QueryRowContext(ctx, `SELECT COALESCE(LOWER(HEX(p.lease_id)),''),LOWER(HEX(p.claim_id)),CAST(d.canonical_name AS CHAR),LOWER(HEX(d.site_id)),
 LOWER(HEX(s.project_id)),LOWER(HEX(pr.org_id)),LOWER(HEX(p.connection_id)),c.zone,c.provider,c.state,p.ttl_seconds,c.credential_ref,
	p.geo_rules,p.managed_rules,p.config_version,p.desired_digest,p.deleting,p.state,COALESCE(p.error_code,''),
 COALESCE(DATE_FORMAT(p.checked_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(DATE_FORMAT(p.applied_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM cdn_steering_policies p JOIN domain_claims d ON d.id=p.claim_id JOIN cdn_sites s ON s.id=d.site_id
 JOIN projects pr ON pr.id=s.project_id JOIN dns_connections c ON c.id=p.connection_id AND c.project_id=s.project_id
 WHERE p.claim_id=UNHEX(?) AND d.verified_at IS NOT NULL AND d.released_at IS NULL`, claim).
		Scan(&policy.lease, &policy.claim, &policy.domain, &policy.site, &policy.project, &policy.org, &policy.connection,
			&policy.zone, &policy.provider, &policy.connectionState, &policy.ttl, &sealed, &rawRules, &rawManaged, &policy.version, &digest, &policy.deleting, &policy.state,
			&policy.errorCode, &policy.checkedAt, &policy.appliedAt)
	if err == nil {
		policy.sealed, policy.digest = sealed, digest
		policy.staged = len(rawManaged) > 0 || policy.appliedAt != ""
		policy.rules, err = decodeGeoRules(rawRules)
		if err != nil || validateGeoRules(policy.provider, policy.rules) != nil {
			return policy, ErrInvalid
		}
		policy.managed, err = decodeGeoRules(rawManaged)
		if err != nil {
			return policy, ErrInvalid
		}
		for _, r := range policy.managed {
			if validateGeoRules(policy.provider, []GeoRule{r}) != nil {
				return policy, ErrInvalid
			}
		}
	}
	return policy, err
}

func readySteeringEndpoints(ctx context.Context, db steeringQueryer, site string) (steeringEndpoints, error) {
	rows, err := db.QueryContext(ctx, `SELECT m.fault_domain,r.cdn_manifest,a.active_digest
 FROM cdn_placements p JOIN machines m ON m.id=p.machine_id
 JOIN assignments a ON a.machine_id=p.machine_id AND a.module=3 AND a.retired_at IS NULL AND a.state='active' AND a.active_rev>0
 JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.active_rev AND r.verified=1 AND r.expires_at>UTC_TIMESTAMP(6)
 JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 JOIN cdn_sites site ON site.id=rs.site_id AND site.project_id=rs.project_id AND site.entitlement_id=rs.entitlement_id
 JOIN entitlements e ON e.id=rs.entitlement_id AND e.project_id=rs.project_id AND e.state='active'
 JOIN contracts ct ON ct.id=e.contract_id AND ct.state='active' AND (ct.valid_until IS NULL OR ct.valid_until>UTC_TIMESTAMP(6))
 JOIN machine_worker_health w ON w.machine_id=m.id AND w.module=3 AND w.active_digest=a.active_digest
 JOIN machine_sessions ms ON ms.machine_id=m.id AND ms.epoch=m.session_epoch AND ms.lease_until>UTC_TIMESTAMP(6)
 JOIN machine_credentials mc ON mc.machine_id=m.id AND mc.cert_digest=ms.cert_digest AND mc.auth_epoch=m.auth_epoch
 WHERE p.site_id=UNHEX(?) AND m.lifecycle='online' AND mc.revoked_at IS NULL AND mc.expires_at>UTC_TIMESTAMP(6)
 AND w.reachable=1 AND w.ready=1 AND w.active_assignment_id=a.id AND w.active_resource_id=a.resource_id
 AND w.active_revision=r.revision AND w.updated_at>UTC_TIMESTAMP(6)-INTERVAL 2 MINUTE
 AND w.last_probe_unix_ms>UNIX_TIMESTAMP(NOW(3)-INTERVAL 2 MINUTE)*1000
 AND w.last_probe_unix_ms<=UNIX_TIMESTAMP(NOW(3)+INTERVAL 2 MINUTE)*1000
 AND (rs.serve_until IS NULL OR rs.serve_until>UTC_TIMESTAMP(6))
 AND JSON_CONTAINS(m.capabilities,'"cdn_https_v1"') AND r.cdn_manifest IS NOT NULL ORDER BY m.fault_domain,p.machine_id`, site)
	if err != nil {
		return steeringEndpoints{}, err
	}
	defer rows.Close()
	byHost := make(map[string][]string)
	byRegion := make(map[string]map[string][]string)
	regions := make(map[string]bool)
	for rows.Next() {
		var region string
		var raw, activeDigest []byte
		if err = rows.Scan(&region, &raw, &activeDigest); err != nil {
			return steeringEndpoints{}, err
		}
		var manifest artifact.Manifest
		if proto.Unmarshal(raw, &manifest) != nil || !policy.ValidCDNOrigins(manifest.GetCdn()) || !bytes.Equal(manifest.GetDesired().GetContentSha256(), activeDigest) {
			continue
		}
		for _, configured := range manifest.GetCdn().Sites {
			if !bytes.Equal(configured.Id, mustBytes16(site)) {
				continue
			}
			for _, listener := range manifest.GetCdn().Listeners {
				if len(listener.Address) != 4 && len(listener.Address) != 16 {
					continue
				}
				address, ok := addressFromBytes(listener.Address)
				if ok && publicDNSAddress(address) {
					for _, host := range configured.VerifiedHosts {
						byHost[host] = append(byHost[host], address.String())
						if byRegion[host] == nil {
							byRegion[host] = map[string][]string{}
						}
						region = strings.TrimSpace(region)
						byRegion[host][region] = append(byRegion[host][region], address.String())
					}
					if strings.TrimSpace(region) != "" {
						regions[strings.TrimSpace(region)] = true
					}
				}
			}
		}
	}
	if err = rows.Err(); err != nil {
		return steeringEndpoints{}, err
	}
	for host, addresses := range byHost {
		sort.Strings(addresses)
		byHost[host] = uniqueSorted(addresses)
		for region, values := range byRegion[host] {
			sort.Strings(values)
			byRegion[host][region] = uniqueSorted(values)
		}
	}
	ready := make([]string, 0, len(regions))
	for region := range regions {
		ready = append(ready, region)
	}
	sort.Strings(ready)
	return steeringEndpoints{byHost: byHost, byRegion: byRegion, regions: ready}, nil
}

func addressFromBytes(raw []byte) (netip.Addr, bool) {
	address, ok := netip.AddrFromSlice(raw)
	return address.Unmap(), ok
}

func uniqueSorted(values []string) []string {
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}

func steeringRecords(addresses []string) []SteeringRecord {
	var v4, v6 []string
	for _, value := range addresses {
		address, err := netip.ParseAddr(value)
		if err != nil || !publicDNSAddress(address) {
			continue
		}
		if address.Is4() {
			v4 = append(v4, address.String())
		} else {
			v6 = append(v6, address.String())
		}
	}
	if len(v4) > maxDNSValues {
		v4 = v4[:maxDNSValues]
	}
	if len(v6) > maxDNSValues {
		v6 = v6[:maxDNSValues]
	}
	out := []SteeringRecord{{Type: "A", Values: append([]string{}, v4...)}, {Type: "AAAA", Values: append([]string{}, v6...)}}
	return out
}

func steeringDigest(policy steeringPolicy, records []SteeringRecord) ([32]byte, error) {
	payload, err := json.Marshal(struct {
		Domain     string           `json:"domain"`
		TTL        uint32           `json:"ttl"`
		Connection string           `json:"connection"`
		Records    []SteeringRecord `json:"records"`
	}{policy.domain, policy.ttl, policy.connection, records})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("cdn-dns-steering-v1|"), payload...)), nil
}

func steeringView(ctx context.Context, db steeringQueryer, site string) (SteeringView, error) {
	endpoints, err := readySteeringEndpoints(ctx, db, site)
	if err != nil {
		return SteeringView{}, err
	}
	rows, err := db.QueryContext(ctx, `SELECT LOWER(HEX(d.id)),CAST(d.canonical_name AS CHAR),
 COALESCE(LOWER(HEX(c.connection_id)),''),COALESCE(c.ttl_seconds,0),c.geo_rules,
 CASE WHEN COALESCE(c.deleting,FALSE) THEN 'disabling' ELSE COALESCE(c.state,'unconfigured') END,
 COALESCE(c.error_code,''),COALESCE(DATE_FORMAT(c.checked_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(DATE_FORMAT(c.applied_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM domain_claims d LEFT JOIN cdn_steering_policies c ON c.claim_id=d.id
 WHERE d.site_id=UNHEX(?) AND d.verified_at IS NOT NULL AND d.released_at IS NULL ORDER BY d.canonical_name`, site)
	if err != nil {
		return SteeringView{}, err
	}
	defer rows.Close()
	view := SteeringView{SiteID: site, ReadyRegions: endpoints.regions, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Claims: []SteeringClaim{}}
	for rows.Next() {
		var claim SteeringClaim
		var rawRules []byte
		if err = rows.Scan(&claim.ClaimID, &claim.Domain, &claim.Connection, &claim.TTLSeconds, &rawRules, &claim.State,
			&claim.ErrorCode, &claim.CheckedAt, &claim.AppliedAt); err != nil {
			return SteeringView{}, err
		}
		claim.GeoRules, err = decodeGeoRules(rawRules)
		if err != nil {
			return SteeringView{}, err
		}
		claim.Desired = visibleRecords(claim.Domain, claim.GeoRules, endpoints)
		view.Claims = append(view.Claims, claim)
	}
	return view, rows.Err()
}

func (s *Service) steeringClaim(ctx context.Context, db steeringQueryer, claimID string) (SteeringClaim, error) {
	loaded, err := loadSteeringPolicy(ctx, db, claimID)
	if err != nil {
		return SteeringClaim{}, err
	}
	endpoints, err := readySteeringEndpoints(ctx, db, loaded.site)
	if err != nil {
		return SteeringClaim{}, err
	}
	state := loaded.state
	if loaded.deleting {
		state = "disabling"
	}
	claim := SteeringClaim{ClaimID: loaded.claim, Domain: loaded.domain, Connection: loaded.connection,
		TTLSeconds: loaded.ttl, State: state, ErrorCode: loaded.errorCode,
		CheckedAt: loaded.checkedAt, AppliedAt: loaded.appliedAt, Desired: []SteeringRecord{}}
	claim.GeoRules = loaded.rules
	claim.Desired = visibleRecords(loaded.domain, loaded.rules, endpoints)
	return claim, nil
}
