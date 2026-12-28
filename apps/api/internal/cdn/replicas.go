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
}

type ReplicaStatus struct {
	PlacementID string `json:"placement_id"`
	MachineID   string `json:"machine_id"`
	FaultDomain string `json:"fault_domain"`
	State       string `json:"state"`
	Revision    string `json:"revision"`
	Verified    bool   `json:"verified"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

func (s *Service) Replicate(ctx context.Context, actor, siteID, key string, input ReplicaInput) (ReplicaStatus, error) {
	if !validID(actor) || !validID(siteID) || !validKey(key) {
		return ReplicaStatus{}, ErrInvalid
	}
	listen, err := parseReleaseInput(ReleaseInput{Listen: input.Listen, ExpiresInSeconds: input.ExpiresInSeconds})
	if err != nil {
		return ReplicaStatus{}, err
	}
	placementInput, err := normalizePlacementInput(PlacementInput{MachineID: input.MachineID,
		CertificateSHA256: input.CertificateSHA256, PublicCacheTTLSeconds: input.PublicCacheTTLSeconds,
		DeniedPaths: input.DeniedPaths})
	if err != nil {
		return ReplicaStatus{}, err
	}
	digest := sha256.Sum256([]byte("cdn.replica.create|" + siteID + "|" + placementInput.MachineID + "|" +
		listen.String() + "|" + input.CertificateSHA256 + "|" + strconv.FormatUint(uint64(input.ExpiresInSeconds), 10)))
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
		gotSite, _, decodeErr := decodeSiteRevision(result)
		if decodeErr != nil {
			return ReplicaStatus{}, ErrConflict
		}
		if gotSite != siteID {
			return ReplicaStatus{}, ErrConflict
		}
		status, loadErr := loadReplicaStatusTx(ctx, tx, siteID, input.MachineID)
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
	var validCertificate bool
	err = tx.QueryRowContext(ctx, `SELECT not_after>UTC_TIMESTAMP(6) FROM certificates
 WHERE fingerprint=UNHEX(?) AND project_id IS NULL FOR UPDATE`, placementInput.CertificateSHA256).Scan(&validCertificate)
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
	published, err := machinestream.PublishCDNPlanTx(ctx, tx, mustBytes16(placementInput.MachineID), base, plan, expires)
	if err != nil {
		if errors.Is(err, machinestream.ErrCDNConflict) || errors.Is(err, machinestream.ErrCDNUnavailable) {
			return ReplicaStatus{}, ruleError("release_conflict", "区域发布版本冲突", ErrConflict)
		}
		return ReplicaStatus{}, err
	}
	result, _ := encodeSiteRevision(siteID, siteRevision)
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

func (s *Service) PublishSiteReplicas(ctx context.Context, actor, siteID string, expiresInSeconds uint32) ([]ReplicaStatus, error) {
	if !validID(actor) || !validID(siteID) || expiresInSeconds < 15 || expiresInSeconds > 86400 {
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
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY machine_id FOR UPDATE`, siteID)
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
		return []ReplicaStatus{}, nil
	}
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Duration(expiresInSeconds) * time.Second)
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
		if _, publishErr := machinestream.PublishCDNPlanTx(ctx, tx, machineRaw, base, plan, expires); publishErr != nil {
			return nil, publishErr
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	statuses := make([]ReplicaStatus, 0, len(machines))
	for _, machine := range machines {
		status, err := s.loadReplicaStatus(ctx, actor, siteID, machine)
		if err != nil {
			return nil, err
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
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

func (s *Service) loadReplicaStatus(ctx context.Context, actor, siteID, machineID string) (ReplicaStatus, error) {
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ReplicaStatus{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		return ReplicaStatus{}, err
	}
	return loadReplicaStatusTx(ctx, tx, siteID, machineID)
}

func loadReplicaStatusTx(ctx context.Context, tx *sql.Tx, siteID, machineID string) (ReplicaStatus, error) {
	var status ReplicaStatus
	var verified sql.NullBool
	var expires string
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.machine_id)),m.fault_domain,
 COALESCE(r.revision,0),r.verified,COALESCE(DATE_FORMAT(r.expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(r.expires_at<=UTC_TIMESTAMP(6),FALSE)
 FROM cdn_placements p JOIN machines m ON m.id=p.machine_id
 LEFT JOIN cdn_releases r ON r.machine_id=p.machine_id AND r.revision=(SELECT MAX(x.revision) FROM cdn_releases x WHERE x.machine_id=p.machine_id)
 WHERE p.site_id=UNHEX(?) AND p.machine_id=UNHEX(?)`, siteID, machineID).
		Scan(&status.PlacementID, &status.MachineID, &status.FaultDomain, &status.Revision, &verified, &expires, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ReplicaStatus{}, ErrNotFound
	}
	if err != nil {
		return ReplicaStatus{}, err
	}
	status.Verified, status.ExpiresAt = verified.Valid && verified.Bool, expires
	switch {
	case status.Revision == "0":
		status.State = "not_released"
	case !verified.Valid:
		status.State = "pending"
	case !verified.Bool:
		status.State = "failed"
	case expired:
		status.State = "expired"
	default:
		status.State = "healthy"
	}
	return status, nil
}
