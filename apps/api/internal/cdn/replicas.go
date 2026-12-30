package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/machinestream"
)

const maxSiteReplicas = 16

type ReplicaInput struct {
	MachineID             string
	CertificateSHA256     string
	Listen                string
	PublicCacheTTLSeconds uint32
	DeniedPaths           []string
	ExpiresInSeconds      uint32
	AutoRenew             bool
}

type ReplicaStatus struct {
	PlacementID string `json:"placement_id"`
	MachineID   string `json:"machine_id"`
	FaultDomain string `json:"fault_domain"`
	State       string `json:"state"`
	Revision    string `json:"revision"`
	Verified    bool   `json:"verified"`
	AutoRenew   bool   `json:"auto_renew"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

// RegionStatus is the customer-safe replica projection. Machine and placement
// identifiers remain operator-only while the affected fault domain, revision,
// expiry and receipt state are visible to the project.
type RegionStatus struct {
	FaultDomain string `json:"fault_domain"`
	State       string `json:"state"`
	Revision    string `json:"revision"`
	Verified    bool   `json:"verified"`
	AutoRenew   bool   `json:"auto_renew"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

func (s *Service) Replicate(ctx context.Context, actor, siteID, key string, input ReplicaInput) (ReplicaStatus, error) {
	if !validID(actor) || !validID(siteID) || !validKey(key) {
		return ReplicaStatus{}, ErrInvalid
	}
	listen, err := parseReleaseInput(ReleaseInput{Listen: input.Listen, ExpiresInSeconds: input.ExpiresInSeconds, AutoRenew: input.AutoRenew})
	if err != nil {
		return ReplicaStatus{}, err
	}
	placementInput, err := normalizePlacementInput(PlacementInput{MachineID: input.MachineID,
		CertificateSHA256: input.CertificateSHA256, PublicCacheTTLSeconds: input.PublicCacheTTLSeconds,
		DeniedPaths: input.DeniedPaths})
	if err != nil {
		return ReplicaStatus{}, err
	}
	canonical, err := json.Marshal(placementInput)
	if err != nil {
		return ReplicaStatus{}, ErrInvalid
	}
	digest := sha256.Sum256(append([]byte("cdn.replica.create|"+siteID+"|"+listen.String()+"|"+leaseKey(input.ExpiresInSeconds, input.AutoRenew)+"|"), canonical...))
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReplicaStatus{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return ReplicaStatus{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return ReplicaStatus{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, siteID, "cdn.replica.create", key, digest, true); err != nil {
		return ReplicaStatus{}, err
	} else if found {
		gotSite, revision, decodeErr := decodeSiteRevision(result)
		if decodeErr != nil {
			return ReplicaStatus{}, ErrConflict
		}
		if gotSite != siteID {
			return ReplicaStatus{}, ErrConflict
		}
		status, loadErr := replicaAtTx(ctx, tx, siteID, placementInput.MachineID, revision)
		if loadErr == nil {
			_ = tx.Commit()
		}
		return status, loadErr
	}
	lifecycle, capable, err := lockMachine(ctx, tx, placementInput.MachineID)
	if errors.Is(err, ErrNotFound) {
		return ReplicaStatus{}, ruleError("machine_unavailable", "CDN 节点不存在", ErrConflict)
	}
	if err != nil {
		return ReplicaStatus{}, err
	}
	if lifecycle == "revoked" || lifecycle != "online" && lifecycle != "enrolled" && lifecycle != "unknown" {
		return ReplicaStatus{}, ruleError("machine_unavailable", "CDN 节点当前不能接收站点", ErrConflict)
	}
	if !capable {
		return ReplicaStatus{}, ruleError("cdn_capability_missing", "节点尚未上报 cdn_https_v1 能力", ErrConflict)
	}
	var siteRevision uint64
	err = tx.QueryRowContext(ctx, "SELECT revision FROM cdn_sites WHERE id=UNHEX(?) FOR UPDATE", siteID).Scan(&siteRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return ReplicaStatus{}, ErrNotFound
	}
	if err != nil {
		return ReplicaStatus{}, err
	}
	validCertificate, err := eligibleCertificateTx(ctx, tx, siteID, placementInput.CertificateSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return ReplicaStatus{}, ruleError("certificate_not_registered", "请先登记区域节点证书", ErrConflict)
	}
	if err != nil {
		return ReplicaStatus{}, err
	}
	if !validCertificate {
		return ReplicaStatus{}, ruleError("certificate_expired", "区域节点证书已过期", ErrConflict)
	}
	var count int
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM cdn_placements WHERE site_id=UNHEX(?) FOR UPDATE", siteID).Scan(&count); err != nil {
		return ReplicaStatus{}, err
	}
	if count >= maxSiteReplicas {
		return ReplicaStatus{}, ruleError("too_many_replicas", "站点已达到多区域副本上限", ErrConflict)
	}
	placementID, err := newID()
	if err != nil {
		return ReplicaStatus{}, err
	}
	namespace, err := randomNamespace()
	if err != nil {
		return ReplicaStatus{}, err
	}
	paths, err := json.Marshal(placementInput.DeniedPaths)
	if err != nil {
		return ReplicaStatus{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_placements
 (id,site_id,machine_id,certificate_sha256,cache_namespace,revision,public_cache_ttl_seconds,denied_paths,created_at,updated_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),1,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`,
		placementID, siteID, placementInput.MachineID, placementInput.CertificateSHA256, hex.EncodeToString(namespace),
		placementInput.PublicCacheTTLSeconds, paths)
	if err != nil {
		if isDuplicate(err) {
			return ReplicaStatus{}, ErrConflict
		}
		return ReplicaStatus{}, err
	}
	var base uint64
	err = tx.QueryRowContext(ctx, `SELECT desired_rev FROM assignments WHERE machine_id=UNHEX(?) AND module=3 AND retired_at IS NULL FOR UPDATE`,
		placementInput.MachineID).Scan(&base)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ReplicaStatus{}, err
	}
	plan, err := s.buildPlanTx(ctx, tx, placementInput.MachineID, listen)
	if err != nil {
		return ReplicaStatus{}, err
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Duration(input.ExpiresInSeconds) * time.Second)
	published, err := publishLeasedTx(ctx, tx, mustBytes16(placementInput.MachineID), base, plan, expires, renewSeconds(input.ExpiresInSeconds, input.AutoRenew))
	if err != nil {
		if errors.Is(err, machinestream.ErrCDNConflict) || errors.Is(err, machinestream.ErrCDNUnavailable) {
			return ReplicaStatus{}, ruleError("release_conflict", "区域发布版本冲突", ErrConflict)
		}
		return ReplicaStatus{}, err
	}
	result, _ := encodeSiteRevision(siteID, published.Revision)
	if err = saveIdempotency(ctx, tx, actor, siteID, "cdn.replica.create", key, digest, result); err != nil {
		return ReplicaStatus{}, err
	}
	if err = recordAudit(ctx, tx, platformScopeID, actor, "cdn.replica.create", placementID, digest[:]); err != nil {
		return ReplicaStatus{}, err
	}
	status, err := loadReplicaStatusTx(ctx, tx, siteID, placementInput.MachineID)
	if err != nil {
		return ReplicaStatus{}, err
	}
	status.Revision = strconv.FormatUint(published.Revision, 10)
	if err = tx.Commit(); err != nil {
		return ReplicaStatus{}, err
	}
	return status, nil
}

func (s *Service) PublishSiteReplicas(ctx context.Context, actor, siteID, key string, expiresInSeconds uint32, autoRenew bool) ([]ReplicaStatus, error) {
	if !validID(actor) || !validID(siteID) || !validKey(key) || autoRenew && expiresInSeconds < minRenewSeconds || expiresInSeconds < minReleaseSeconds || expiresInSeconds > maxReleaseSeconds {
		return nil, ErrInvalid
	}
	ctx = WithRequestID(ctx, auditRequestID(ctx))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return nil, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return nil, err
	}
	const action = "cdn.replica.publish"
	digest := sha256.Sum256([]byte(action + "|" + siteID + "|" + leaseKey(expiresInSeconds, autoRenew)))
	if found, result, err := idempotency(ctx, tx, actor, siteID, action, key, digest, true); err != nil {
		return nil, err
	} else if found {
		return replicaReceipts(ctx, tx, siteID, result)
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id`, siteID)
	if err != nil {
		return nil, err
	}
	var machines []string
	for rows.Next() {
		var machine string
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return nil, err
		}
		machines = append(machines, machine)
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	if len(machines) == 0 {
		return nil, ErrNotFound
	}
	for _, machine := range machines {
		var ok int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines WHERE id=UNHEX(?) FOR UPDATE`, machine).Scan(&ok); err != nil {
			return nil, err
		}
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Duration(expiresInSeconds) * time.Second)
	result := make([]byte, 0, len(machines)*24)
	for _, machine := range machines {
		machineRaw := mustBytes16(machine)
		listen, listenErr := previousListenTx(ctx, tx, machineRaw)
		if listenErr != nil {
			return nil, listenErr
		}
		var base uint64
		err = tx.QueryRowContext(ctx, `SELECT desired_rev FROM assignments WHERE machine_id=? AND module=3 AND retired_at IS NULL FOR UPDATE`, machineRaw).Scan(&base)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		plan, buildErr := s.buildPlanTx(ctx, tx, machine, listen)
		if buildErr != nil {
			return nil, buildErr
		}
		published, publishErr := publishLeasedTx(ctx, tx, machineRaw, base, plan, expires, renewSeconds(expiresInSeconds, autoRenew))
		if publishErr != nil {
			return nil, publishErr
		}
		ref, err := encodeSiteRevision(machine, published.Revision)
		if err != nil {
			return nil, err
		}
		result = append(result, ref...)
	}
	if err = saveIdempotency(ctx, tx, actor, siteID, action, key, digest, result); err != nil {
		return nil, err
	}
	if err = recordAudit(ctx, tx, platformScopeID, actor, action, siteID, digest[:]); err != nil {
		return nil, err
	}
	statuses, err := replicaReceipts(ctx, tx, siteID, result)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return statuses, nil
}

func replicaReceipts(ctx context.Context, tx *sql.Tx, siteID string, result []byte) ([]ReplicaStatus, error) {
	if len(result) == 0 || len(result)%24 != 0 || len(result) > maxSiteReplicas*24 {
		return nil, ErrConflict
	}
	out := make([]ReplicaStatus, 0, len(result)/24)
	for len(result) > 0 {
		machine, revision, err := decodeSiteRevision(result[:24])
		if err != nil {
			return nil, err
		}
		status, err := replicaAtTx(ctx, tx, siteID, machine, revision)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
		result = result[24:]
	}
	return out, nil
}

func (s *Service) ListReplicas(ctx context.Context, actor, siteID string) ([]ReplicaStatus, error) {
	if !validID(actor) || !validID(siteID) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id`, siteID)
	if err != nil {
		return nil, err
	}
	var machines []string
	for rows.Next() {
		var machine string
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return nil, err
		}
		machines = append(machines, machine)
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	out := make([]ReplicaStatus, 0, len(machines))
	for _, machine := range machines {
		status, err := loadReplicaStatusTx(ctx, tx, siteID, machine)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MachineID < out[j].MachineID })
	return out, nil
}

func (s *Service) SiteRegions(ctx context.Context, actor, project, siteID string) ([]RegionStatus, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return nil, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id`, siteID)
	if err != nil {
		return nil, err
	}
	var machines []string
	for rows.Next() {
		var machine string
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return nil, err
		}
		machines = append(machines, machine)
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	out := make([]RegionStatus, 0, len(machines))
	for _, machine := range machines {
		replica, err := replicaAtTx(ctx, tx, siteID, machine, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, RegionStatus{FaultDomain: replica.FaultDomain, State: replica.State,
			Revision: replica.Revision, Verified: replica.Verified, AutoRenew: replica.AutoRenew,
			ExpiresAt: replica.ExpiresAt})
	}
	return out, nil
}

func loadReplicaStatusTx(ctx context.Context, tx *sql.Tx, siteID, machineID string) (ReplicaStatus, error) {
	return replicaAtTx(ctx, tx, siteID, machineID, 0)
}

func replicaAtTx(ctx context.Context, tx *sql.Tx, siteID, machineID string, revision uint64) (ReplicaStatus, error) {
	var status ReplicaStatus
	var verified sql.NullBool
	var expires string
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.machine_id)),m.fault_domain,
 COALESCE(r.revision,0),IF(COALESCE(r.error_code,'')='',r.verified,FALSE),COALESCE(DATE_FORMAT(LEAST(r.expires_at,COALESCE(rs.serve_until,r.expires_at)),'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(LEAST(r.expires_at,COALESCE(rs.serve_until,r.expires_at))<=UTC_TIMESTAMP(6),FALSE),COALESCE(r.renew_seconds>0,FALSE)
 FROM cdn_placements p JOIN machines m ON m.id=p.machine_id
 LEFT JOIN cdn_releases r ON r.machine_id=p.machine_id AND r.revision=COALESCE(NULLIF(?,0),(SELECT MAX(x.revision) FROM cdn_releases x WHERE x.machine_id=p.machine_id))
 AND EXISTS(SELECT 1 FROM cdn_release_sites x WHERE x.operation_id=r.operation_id AND x.site_id=p.site_id)
 LEFT JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 WHERE p.site_id=UNHEX(?) AND p.machine_id=UNHEX(?)`, revision, siteID, machineID).
		Scan(&status.PlacementID, &status.MachineID, &status.FaultDomain, &status.Revision, &verified, &expires, &expired, &status.AutoRenew)
	if errors.Is(err, sql.ErrNoRows) {
		return ReplicaStatus{}, ErrNotFound
	}
	if err != nil {
		return ReplicaStatus{}, err
	}
	status.Verified, status.ExpiresAt = verified.Valid && verified.Bool && !expired, expires
	switch {
	case status.Revision == "0":
		status.State = "not_released"
	case expired:
		status.State = "expired"
	case !verified.Valid:
		status.State = "pending"
	case !verified.Bool:
		status.State = "failed"
	default:
		status.State = "healthy"
	}
	return status, nil
}
