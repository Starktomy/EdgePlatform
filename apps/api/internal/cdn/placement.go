package cdn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type PlacementInput struct {
	MachineID             string
	CertificateSHA256     string
	PublicCacheTTLSeconds uint32
	DeniedPaths           []string
}

type Placement struct {
	ID                    string   `json:"id"`
	SiteID                string   `json:"site_id"`
	MachineID             string   `json:"machine_id"`
	CertificateSHA256     string   `json:"certificate_sha256"`
	CacheNamespace        string   `json:"cache_namespace"`
	Revision              string   `json:"revision"`
	PublicCacheTTLSeconds uint32   `json:"public_cache_ttl_seconds"`
	DeniedPaths           []string `json:"denied_paths"`
	UpdatedAt             string   `json:"updated_at"`
}

func normalizeDeniedPaths(input []string) ([]string, error) {
	if len(input) > 64 {
		return nil, ErrInvalid
	}
	seen := make(map[string]bool, len(input))
	out := make([]string, 0, len(input))
	for _, path := range input {
		if len(path) == 0 || len(path) > 1024 || !utf8.ValidString(path) || !validPathPolicy(path) {
			return nil, ErrInvalid
		}
		if strings.IndexFunc(path, unicode.IsControl) >= 0 {
			return nil, ErrInvalid
		}
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out, nil
}

func validPathPolicy(path string) bool {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\\#?%;") || strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func normalizePlacementInput(input PlacementInput) (PlacementInput, error) {
	if !validID(input.MachineID) || input.PublicCacheTTLSeconds > 3600 || len(input.CertificateSHA256) != 64 ||
		strings.ToLower(input.CertificateSHA256) != input.CertificateSHA256 {
		return PlacementInput{}, ErrInvalid
	}
	fingerprint, err := hex.DecodeString(input.CertificateSHA256)
	if err != nil || len(fingerprint) != sha256.Size {
		return PlacementInput{}, ErrInvalid
	}
	denied, err := normalizeDeniedPaths(input.DeniedPaths)
	if err != nil {
		return PlacementInput{}, err
	}
	input.DeniedPaths = denied
	return input, nil
}

func loadPlacementTx(ctx context.Context, tx *sql.Tx, siteID string) (Placement, error) {
	var placement Placement
	var machine, fingerprint, namespace string
	var revision uint64
	var paths []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(machine_id)),LOWER(HEX(certificate_sha256)),
 LOWER(HEX(cache_namespace)),revision,public_cache_ttl_seconds,CAST(denied_paths AS CHAR),
 DATE_FORMAT(updated_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY created_at,id LIMIT 1`, siteID).
		Scan(&placement.ID, &machine, &fingerprint, &namespace, &revision, &placement.PublicCacheTTLSeconds, &paths, &placement.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Placement{}, ErrNotFound
	}
	if err != nil {
		return Placement{}, err
	}
	placement.SiteID, placement.MachineID = siteID, machine
	placement.CertificateSHA256, placement.CacheNamespace = fingerprint, namespace
	placement.Revision = strconv.FormatUint(revision, 10)
	if err := json.Unmarshal(paths, &placement.DeniedPaths); err != nil || placement.DeniedPaths == nil {
		return Placement{}, ErrNotFound
	}
	return placement, nil
}

func loadPlacementForMachineTx(ctx context.Context, tx *sql.Tx, siteID, machineID string) (Placement, error) {
	var placement Placement
	var machine, fingerprint, namespace string
	var revision uint64
	var paths []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(machine_id)),LOWER(HEX(certificate_sha256)),
 LOWER(HEX(cache_namespace)),revision,public_cache_ttl_seconds,CAST(denied_paths AS CHAR),
 DATE_FORMAT(updated_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM cdn_placements WHERE site_id=UNHEX(?) AND machine_id=UNHEX(?)`, siteID, machineID).
		Scan(&placement.ID, &machine, &fingerprint, &namespace, &revision, &placement.PublicCacheTTLSeconds, &paths, &placement.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Placement{}, ErrNotFound
	}
	if err != nil {
		return Placement{}, err
	}
	placement.SiteID, placement.MachineID = siteID, machine
	placement.CertificateSHA256, placement.CacheNamespace = fingerprint, namespace
	placement.Revision = strconv.FormatUint(revision, 10)
	if err := json.Unmarshal(paths, &placement.DeniedPaths); err != nil || placement.DeniedPaths == nil {
		return Placement{}, ErrNotFound
	}
	return placement, nil
}

func (s *Service) GetPlacement(ctx context.Context, actor, siteID string) (Placement, error) {
	if !validID(actor) || !validID(siteID) {
		return Placement{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Placement{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return Placement{}, err
	}
	return loadPlacementTx(ctx, tx, siteID)
}

func lockMachine(ctx context.Context, tx *sql.Tx, id string) (string, bool, error) {
	var lifecycle string
	var cdnCapable bool
	err := tx.QueryRowContext(ctx, `SELECT lifecycle,
 JSON_CONTAINS(capabilities, '"cdn_https_v1"')
 FROM machines WHERE id=UNHEX(?) FOR UPDATE`, id).Scan(&lifecycle, &cdnCapable)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	}
	return lifecycle, cdnCapable, err
}

func randomNamespace() ([]byte, error) {
	namespace := make([]byte, 16)
	if _, err := rand.Read(namespace); err != nil {
		return nil, err
	}
	return namespace, nil
}

func (s *Service) PutPlacement(ctx context.Context, actor, siteID, key, ifMatch string, input PlacementInput) (Placement, error) {
	if !validKey(key) || !validID(siteID) {
		return Placement{}, ErrInvalid
	}
	normalized, err := normalizePlacementInput(input)
	if err != nil {
		return Placement{}, err
	}
	input = normalized
	digest := sha256.Sum256([]byte("cdn.placement.put|" + siteID + "|" + input.MachineID + "|" +
		input.CertificateSHA256 + "|" + strconv.FormatUint(uint64(input.PublicCacheTTLSeconds), 10) + "|" +
		strings.Join(input.DeniedPaths, "\n") + "|" + ifMatch))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Placement{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return Placement{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return Placement{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, siteID, "cdn.placement.put", key, digest, true); err != nil {
		return Placement{}, err
	} else if found {
		gotSite, revision, err := decodeSiteRevision(result)
		if err != nil || gotSite != siteID {
			return Placement{}, ErrConflict
		}
		placement, err := loadPlacementTx(ctx, tx, siteID)
		if err != nil || placement.Revision != strconv.FormatUint(revision, 10) {
			return Placement{}, ErrConflict
		}
		return placement, nil
	}

	var oldMachine string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM cdn_placements WHERE site_id=UNHEX(?) ORDER BY created_at,id LIMIT 1`, siteID).Scan(&oldMachine)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Placement{}, err
	}
	toLock := []string{input.MachineID}
	if oldMachine != "" && oldMachine != input.MachineID {
		toLock = append(toLock, oldMachine)
	}
	sort.Strings(toLock)
	for _, machine := range toLock {
		lifecycle, capable, err := lockMachine(ctx, tx, machine)
		if err != nil {
			return Placement{}, err
		}
		if machine == input.MachineID {
			if lifecycle == "revoked" {
				return Placement{}, ruleError("machine_revoked", "节点已撤销，不能用于 CDN 发布", ErrConflict)
			}
			if lifecycle != "online" && lifecycle != "enrolled" && lifecycle != "unknown" {
				return Placement{}, ruleError("machine_not_enrolled", "节点尚未注册，不能用于 CDN 发布", ErrConflict)
			}
			if !capable {
				return Placement{}, ruleError("cdn_capability_missing", "节点尚未上报 cdn_https_v1 能力", ErrConflict)
			}
		}
	}

	var siteRevision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_sites WHERE id=UNHEX(?) FOR UPDATE`, siteID).Scan(&siteRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return Placement{}, ErrNotFound
	}
	if err != nil {
		return Placement{}, err
	}
	validCertificate, err := eligibleCertificateTx(ctx, tx, siteID, input.CertificateSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return Placement{}, ruleError("certificate_not_registered", "请先登记节点本机已预置证书的指纹和有效期", ErrConflict)
	}
	if err != nil {
		return Placement{}, err
	}
	if !validCertificate {
		return Placement{}, ruleError("certificate_expired", "登记的证书已过期，不能用于站点发布", ErrConflict)
	}

	existing, err := loadPlacementTx(ctx, tx, siteID)
	if err == nil && existing.MachineID != oldMachine {
		// Another actor moved this site after our initial machine read. The
		// old machine is therefore not part of our locked set; fail and let
		// the operator retry against the new revision instead of updating a
		// row whose machine lock ordering we did not establish.
		return Placement{}, ErrConflict
	}
	oldRevision := uint64(0)
	if err == nil {
		var managed bool
		if queryErr := tx.QueryRowContext(ctx, `SELECT NOT p.manual_source OR EXISTS(
 SELECT 1 FROM cdn_placement_clusters pc WHERE pc.placement_id=p.id) OR p.drain_since IS NOT NULL
 FROM cdn_placements p WHERE p.id=UNHEX(?) FOR UPDATE`, existing.ID).Scan(&managed); queryErr != nil {
			return Placement{}, queryErr
		}
		if managed && existing.MachineID != input.MachineID {
			return Placement{}, ruleError("cluster_managed_placement", "集群部署不能直接迁移，请先从集群部署调整机器", ErrConflict)
		}
	}
	if err == nil {
		oldRevision, err = strconv.ParseUint(existing.Revision, 10, 64)
		if err != nil {
			return Placement{}, ErrInvalid
		}
	} else if !errors.Is(err, ErrNotFound) {
		return Placement{}, err
	}
	if !validIfMatch(ifMatch, oldRevision) {
		return Placement{}, ErrPrecondition
	}
	unchanged := err == nil && existing.MachineID == input.MachineID &&
		existing.CertificateSHA256 == input.CertificateSHA256 && existing.PublicCacheTTLSeconds == input.PublicCacheTTLSeconds &&
		strings.Join(existing.DeniedPaths, "\n") == strings.Join(input.DeniedPaths, "\n")

	var revision uint64
	var namespace []byte
	if unchanged {
		revision = oldRevision
		namespace, err = hex.DecodeString(existing.CacheNamespace)
		if err != nil {
			return Placement{}, ErrInvalid
		}
	} else if err != nil {
		revision, namespace = 1, nil
		namespace, err = randomNamespace()
		if err != nil {
			return Placement{}, err
		}
		paths, err := json.Marshal(input.DeniedPaths)
		if err != nil {
			return Placement{}, err
		}
		placementID, idErr := newID()
		if idErr != nil {
			return Placement{}, idErr
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO cdn_placements
 (id,site_id,machine_id,certificate_sha256,cache_namespace,revision,public_cache_ttl_seconds,denied_paths,created_at,updated_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`,
			placementID, siteID, input.MachineID, input.CertificateSHA256, hex.EncodeToString(namespace), revision,
			input.PublicCacheTTLSeconds, paths)
		if err != nil {
			return Placement{}, err
		}
	} else {
		revision = oldRevision + 1
		namespace, err = hex.DecodeString(existing.CacheNamespace)
		if err != nil {
			return Placement{}, ErrInvalid
		}
		paths, err := json.Marshal(input.DeniedPaths)
		if err != nil {
			return Placement{}, err
		}
		result, updateErr := tx.ExecContext(ctx, `UPDATE cdn_placements SET machine_id=UNHEX(?),certificate_sha256=UNHEX(?),
 revision=?,public_cache_ttl_seconds=?,denied_paths=?,updated_at=UTC_TIMESTAMP(6)
 WHERE id=UNHEX(?) AND revision=?`, input.MachineID, input.CertificateSHA256, revision,
			input.PublicCacheTTLSeconds, paths, existing.ID, oldRevision)
		if updateErr == nil {
			var affected int64
			affected, updateErr = result.RowsAffected()
			if updateErr == nil && affected != 1 {
				return Placement{}, ErrConflict
			}
		}
		if isDuplicate(updateErr) {
			return Placement{}, ErrConflict
		}
		err = updateErr
		if err != nil {
			return Placement{}, err
		}
	}
	raw, err := encodeSiteRevision(siteID, revision)
	if err != nil {
		return Placement{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, siteID, "cdn.placement.put", key, digest, raw); err != nil {
		return Placement{}, err
	}
	if err := recordAudit(ctx, tx, platformScopeID, actor, "cdn.placement.put", siteID, digest[:]); err != nil {
		return Placement{}, err
	}
	placement, err := loadPlacementTx(ctx, tx, siteID)
	if err != nil {
		return Placement{}, err
	}
	if err := tx.Commit(); err != nil {
		return Placement{}, err
	}
	return placement, nil
}
