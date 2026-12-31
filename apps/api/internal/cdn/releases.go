package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/machinestream"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"edge.local/platform/contracts/netpolicy"
	"google.golang.org/protobuf/proto"
)

const (
	minReleaseSeconds = 15
	maxReleaseSeconds = 86400
	maxPlanSites      = 128
	maxPlanHosts      = 256
)

// CacheLimits is a machine-wide budget. An explicit zero disables that tier.
type CacheLimits struct {
	MemoryMiB uint32 `json:"memory_mib"`
	DiskMiB   uint32 `json:"disk_mib"`
}

func releaseSettings(raw []byte) (string, *CacheLimits, error) {
	if len(raw) == 0 { // historical release with a retired manifest
		return "", nil, nil
	}
	var m artifact.Manifest
	if proto.Unmarshal(raw, &m) != nil || m.GetCdn() == nil {
		return "", nil, ErrConflict
	}
	listen, err := listenerFromPlan(m.GetCdn())
	if err != nil {
		return "", nil, err
	}
	if v := m.GetCdn().CacheLimits; v != nil {
		return listen.String(), &CacheLimits{MemoryMiB: v.MemoryMib, DiskMiB: v.DiskMib}, nil
	}
	return listen.String(), nil, nil
}

func (l *CacheLimits) wire() *artifact.CDNCacheLimits {
	if l == nil {
		return nil
	}
	return &artifact.CDNCacheLimits{MemoryMib: l.MemoryMiB, DiskMib: l.DiskMiB}
}

type ReleaseInput struct {
	CacheLimits      *CacheLimits
	Listen           string
	ExpiresInSeconds uint32
	AutoRenew        bool
}

type ReleaseStatus struct {
	Listen       string       `json:"listen,omitempty"`
	RenewSeconds uint32       `json:"renew_seconds,omitempty"`
	CacheLimits  *CacheLimits `json:"cache_limits,omitempty"`
	Revision     string       `json:"revision"`
	AssignmentID string       `json:"assignment_id"`
	State        string       `json:"state"`
	Verified     bool         `json:"verified"`
	Pending      bool         `json:"pending"`
	Expired      bool         `json:"expired"`
	AutoRenew    bool         `json:"auto_renew"`
	ExpiresAt    string       `json:"expires_at"`
	ReceivedAt   string       `json:"received_at,omitempty"`
	ErrorCode    string       `json:"error_code,omitempty"`
}

func parseReleaseInput(input ReleaseInput) (netip.AddrPort, error) {
	if l := input.CacheLimits; l != nil && (l.MemoryMiB > 4096 || l.DiskMiB > 16384) {
		return netip.AddrPort{}, ErrInvalid
	}
	listen, err := netip.ParseAddrPort(input.Listen)
	if err != nil || !listen.IsValid() || listen.Port() == 0 || listen.Addr().Zone() != "" ||
		listen.Addr().IsUnspecified() || listen.Addr().IsMulticast() ||
		input.AutoRenew && input.ExpiresInSeconds < minRenewSeconds || input.ExpiresInSeconds < minReleaseSeconds || input.ExpiresInSeconds > maxReleaseSeconds {
		return netip.AddrPort{}, ErrInvalid
	}
	return netip.AddrPortFrom(listen.Addr().Unmap(), listen.Port()), nil
}

func loadReleaseStatusTx(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64) (ReleaseStatus, error) {
	var status ReleaseStatus
	var assignment string
	var verified sql.NullBool
	var expiresAt string
	var receivedAt string
	var expired bool
	var value uint64
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT r.revision,LOWER(HEX(r.assignment_id)),r.verified,
 DATE_FORMAT(r.expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 COALESCE(DATE_FORMAT(r.received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(r.error_code,''),r.expires_at<=UTC_TIMESTAMP(6),r.renew_seconds,r.cdn_manifest
 FROM cdn_releases r WHERE r.machine_id=? AND r.revision=?`, machine, revision).
		Scan(&value, &assignment, &verified, &expiresAt, &receivedAt, &status.ErrorCode, &expired, &status.RenewSeconds, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	status.AutoRenew = status.RenewSeconds != 0
	status.Listen, status.CacheLimits, err = releaseSettings(raw)
	if err != nil {
		return ReleaseStatus{}, err
	}
	status.Revision = strconv.FormatUint(value, 10)
	status.AssignmentID = assignment
	status.ExpiresAt, status.ReceivedAt, status.Expired = expiresAt, receivedAt, expired
	status.Verified = verified.Valid && verified.Bool && status.ErrorCode == ""
	status.Pending = !verified.Valid && !expired && status.ErrorCode == ""
	switch {
	case status.Pending:
		status.State = "pending"
	case expired && (!verified.Valid || status.Verified):
		status.State = "expired"
	case status.Verified:
		status.State = "verified"
	default:
		status.State = "failed"
	}
	return status, nil
}

func (s *Service) LatestRelease(ctx context.Context, actor, machineID string) (ReleaseStatus, error) {
	if !validID(actor) || !validID(machineID) {
		return ReleaseStatus{}, ErrInvalid
	}
	machine, err := hex.DecodeString(machineID)
	if err != nil {
		return ReleaseStatus{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return ReleaseStatus{}, err
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_releases
 WHERE machine_id=? ORDER BY revision DESC LIMIT 1`, machine).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	return loadReleaseStatusTx(ctx, tx, machine, revision)
}

func validOriginHostHeader(origin Origin) bool {
	if origin.HostHeader == "" {
		return false
	}
	header, err := normalizeOriginName(origin.HostHeader)
	return err == nil && header == origin.HostHeader
}

// buildPlanTx expects the caller to hold the machine lock. It locks all
// placements and sites in a deterministic order before reading versions,
// domains and origins so a concurrent site update cannot split a snapshot.
func (s *Service) buildPlanTx(ctx context.Context, tx *sql.Tx, machine string, listen netip.AddrPort) (*artifact.CDNPlan, error) {
	machineRaw, err := hex.DecodeString(machine)
	if err != nil {
		return nil, ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT site_id FROM cdn_placements
 WHERE machine_id=? ORDER BY site_id FOR UPDATE`, machineRaw)
	if err != nil {
		return nil, err
	}
	var siteIDs []string
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return nil, err
		}
		siteIDs = append(siteIDs, hex.EncodeToString(raw))
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, siteID := range siteIDs {
		var exists int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) FOR UPDATE`, siteID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
	}

	plan := &artifact.CDNPlan{Listeners: []*artifact.Listener{{
		Address: listen.Addr().AsSlice(), Port: uint32(listen.Port()), Transport: artifact.Listener_TCP,
	}}}
	// Rebuilding placements, including replica publication, must not reset
	// the machine budget. Only an explicit staff release can change it.
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT cdn_manifest FROM cdn_releases WHERE machine_id=? AND cdn_manifest IS NOT NULL AND (verified IS NULL OR verified=1) ORDER BY COALESCE(verified,0) DESC, revision DESC LIMIT 1`, machineRaw).Scan(&prior)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	_, limits, err := releaseSettings(prior)
	if err != nil {
		return nil, err
	}
	plan.CacheLimits = limits.wire()
	// Existing multi-VIP groups can only be reused as a whole. A single-IP
	// form must not withdraw extra listeners or expose new sites implicitly.
	if len(prior) > 0 {
		var manifest artifact.Manifest
		if proto.Unmarshal(prior, &manifest) != nil {
			return nil, ErrConflict
		}
		if len(manifest.GetCdn().GetListeners()) > 1 {
			published, err := listenerFromPlan(manifest.GetCdn())
			if err != nil || published != listen {
				return nil, ErrConflict
			}
			plan.Listeners = manifest.GetCdn().Listeners
		}
	}
	seenHosts := make(map[string]bool)
	for _, siteID := range siteIDs {
		site, err := loadSiteTx(ctx, tx, siteID)
		if err != nil {
			return nil, err
		}
		if !site.Enabled {
			continue
		}
		verified := sortedVerifiedDomains(site.Domains)
		artifactSite, err := s.compileSiteForMachineTx(ctx, tx, machine, listen, site, verified)
		if err != nil {
			return nil, err
		}
		for _, host := range verified {
			if seenHosts[host] || len(seenHosts) >= maxPlanHosts {
				return nil, ruleError("host_conflict", "多个站点声明了同一域名或域名数量超过上限", ErrConflict)
			}
			seenHosts[host] = true
		}
		if len(plan.Sites) >= maxPlanSites {
			return nil, ruleError("too_many_sites", "单机 CDN 快照最多包含 128 个站点", ErrConflict)
		}
		plan.Sites = append(plan.Sites, artifactSite)
	}
	return plan, nil
}

// compileSiteForMachineTx validates and compiles one immutable site snapshot.
// The caller holds the locks for the machine, placement, site and version.
func (s *Service) compileSiteForMachineTx(ctx context.Context, tx *sql.Tx, machine string,
	listen netip.AddrPort, site Site, verified []string) (*artifact.Site, error) {
	if len(verified) == 0 {
		return nil, ruleError("site_domain_unverified", "站点没有已验证域名，不能发布", ErrConflict)
	}
	if len(site.Origins) == 0 || len(site.Origins) > 8 {
		return nil, ruleError("invalid_origin_count", "每站点必须配置 1 至 8 个源站", ErrConflict)
	}
	placement, err := loadPlacementForMachineTx(ctx, tx, site.ID, machine)
	if err != nil {
		return nil, err
	}
	if placement.MachineID != machine {
		return nil, ruleError("placement_machine_conflict", "站点放置节点与当前发布节点不一致", ErrConflict)
	}
	namespace, err := hex.DecodeString(placement.CacheNamespace)
	if err != nil || len(namespace) != 16 {
		return nil, ErrInvalid
	}
	certificate, err := hex.DecodeString(placement.CertificateSHA256)
	if err != nil || len(certificate) != sha256.Size {
		return nil, ErrInvalid
	}
	validCertificate, err := eligibleCertificateTx(ctx, tx, site.ID, placement.CertificateSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ruleError("certificate_not_registered", "站点证书元数据不存在", ErrConflict)
	}
	if err != nil {
		return nil, err
	}
	if !validCertificate {
		return nil, ruleError("certificate_expired", "站点证书已过期，不能发布", ErrConflict)
	}
	paths, err := normalizeDeniedPaths(placement.DeniedPaths)
	if err != nil {
		return nil, ruleError("invalid_denied_paths", "站点路径规则无效", ErrConflict)
	}
	siteRevision, err := strconv.ParseUint(site.Revision, 10, 64)
	if err != nil || siteRevision == 0 || !validID(site.ProjectID) || !validID(site.EntitlementID) {
		return nil, ErrInvalid
	}
	artifactSite := &artifact.Site{
		Id: mustBytes16(site.ID), Revision: siteRevision, VerifiedHosts: append([]string(nil), verified...),
		ProjectId: mustBytes16(site.ProjectID), EntitlementId: mustBytes16(site.EntitlementID),
		CacheNamespace: namespace, CertificateSha256: certificate, DeniedPaths: paths,
		PublicCacheTtlSeconds: placement.PublicCacheTTLSeconds,
	}
	if err := compilePurgesTx(ctx, tx, artifactSite); err != nil {
		return nil, err
	}
	wafPolicy, err := compileWAFTx(ctx, tx, site.ID)
	if err != nil {
		return nil, err
	}
	if wafPolicy != nil {
		rawPolicy, marshalErr := proto.MarshalOptions{Deterministic: true}.Marshal(wafPolicy)
		if marshalErr != nil || len(rawPolicy) > 256<<10 {
			return nil, ErrInvalid
		}
		artifactSite.WafRef = rawPolicy
	}
	sealedCertificate, err := s.sealedCertificateForMachineTx(ctx, tx, machine, site.ID, placement.CertificateSHA256, verified)
	if err != nil {
		return nil, err
	}
	artifactSite.SealedCertificateRef = sealedCertificate
	hasH3 := false
	origins := make([]*artifact.CDNOrigin, 0, len(site.Origins))
	for _, origin := range site.Origins {
		if origin.Scheme == "h3" {
			hasH3 = true
		}
		if origin.Scheme != "http" && origin.Scheme != "https" && origin.Scheme != "h3" {
			return nil, ruleError("invalid_origin", "源站协议无效", ErrConflict)
		}
		if !validOriginHostHeader(origin) {
			return nil, ruleError("origin_host_header_required", "部署到节点时源站必须同时提供合法的 host_header", ErrConflict)
		}
		originAddr, err := netip.ParseAddr(origin.Host)
		if err != nil || !netpolicy.PublicIP(originAddr) {
			return nil, ruleError("origin_address_required", "源站地址必须是固定公网 IP", ErrConflict)
		}
		if originAddr == listen.Addr().Unmap() {
			return nil, ruleError("origin_listener_conflict", "回源地址不能使用 CDN 监听 IP", ErrConflict)
		}
		if (origin.Scheme != "http") != (origin.TLSName != "") ||
			(origin.TLSName != "" && !netpolicy.DNSName(origin.TLSName)) ||
			origin.Port == 0 || origin.Port > 65535 || origin.Weight == 0 || origin.Weight > 1000 {
			return nil, ruleError("invalid_origin", "源站端口、权重或 TLS 主机名无效", ErrConflict)
		}
		origins = append(origins, &artifact.CDNOrigin{
			Address: originAddr.AsSlice(), Port: origin.Port, Host: origin.HostHeader,
			TlsName: origin.TLSName, Weight: origin.Weight, Http3: origin.Scheme == "h3",
		})
	}
	if hasH3 {
		var reachable bool
		var rawFeatures sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT reachable,features FROM machine_worker_health WHERE machine_id=? AND module=3`, mustBytes16(machine)).Scan(&reachable, &rawFeatures)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		var features []string
		if !reachable || !rawFeatures.Valid || json.Unmarshal([]byte(rawFeatures.String), &features) != nil || !slices.Contains(features, "origin_http3") {
			return nil, ruleError("origin_http3_unsupported", "目标节点 CDN 组件尚未支持 HTTP/3 回源", ErrConflict)
		}
	}
	artifactSite.Origins = origins
	artifactSite.Backend = &artifact.Site_HttpOrigin{HttpOrigin: origins[0]}
	return artifactSite, nil
}

func mustBytes16(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

// PublishRelease builds and persists a complete machine snapshot atomically.
// Existing assignments are fenced by their current desired revision; retrying
// the same Idempotency-Key returns the original release without a new version.
func (s *Service) PublishRelease(ctx context.Context, actor, machineID, key string, input ReleaseInput) (ReleaseStatus, error) {
	if !validKey(key) || !validID(machineID) {
		return ReleaseStatus{}, ErrInvalid
	}
	listen, err := parseReleaseInput(input)
	if err != nil {
		return ReleaseStatus{}, err
	}
	machine, err := hex.DecodeString(machineID)
	if err != nil || len(machine) != 16 {
		return ReleaseStatus{}, ErrInvalid
	}
	payload := "cdn.release.create|" + machineID + "|" + listen.String() + "|" + leaseKey(input.ExpiresInSeconds, input.AutoRenew)
	if l := input.CacheLimits; l != nil {
		payload += "|cache|" + strconv.FormatUint(uint64(l.MemoryMiB), 10) + "|" + strconv.FormatUint(uint64(l.DiskMiB), 10)
	}
	digest := sha256.Sum256([]byte(payload))
	expires := time.Now().UTC().Truncate(time.Millisecond).Add(time.Duration(input.ExpiresInSeconds) * time.Second)
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return ReleaseStatus{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return ReleaseStatus{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, machineID, "cdn.release.create", key, digest, true); err != nil {
		return ReleaseStatus{}, err
	} else if found {
		gotMachine, revision, err := decodeSiteRevision(result)
		if err != nil || gotMachine != machineID {
			return ReleaseStatus{}, ErrConflict
		}
		return loadReleaseStatusTx(ctx, tx, machine, revision)
	}
	var lifecycle string
	var capable bool
	err = tx.QueryRowContext(ctx, `SELECT lifecycle,JSON_CONTAINS(capabilities,'"cdn_https_v1"')
 FROM machines WHERE id=? AND lifecycle IN ('enrolled','online','unknown') FOR UPDATE`, machine).Scan(&lifecycle, &capable)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ruleError("machine_unavailable", "节点未注册或已撤销，不能发布 CDN", ErrConflict)
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	if !capable {
		return ReleaseStatus{}, ruleError("cdn_capability_missing", "节点尚未上报 cdn_https_v1 能力", ErrConflict)
	}
	// Lock the assignment before reading placements, matching placement updates.
	var base uint64
	err = tx.QueryRowContext(ctx, `SELECT desired_rev FROM assignments
 WHERE machine_id=? AND module=3 AND retired_at IS NULL FOR UPDATE`, machine).Scan(&base)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, err
	}
	plan, err := s.buildPlanTx(ctx, tx, machineID, listen)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if input.CacheLimits != nil {
		plan.CacheLimits = input.CacheLimits.wire()
	}
	published, err := publishLeasedTx(ctx, tx, machine, base, plan, expires, renewSeconds(input.ExpiresInSeconds, input.AutoRenew))
	if errors.Is(err, machinestream.ErrCDNConflict) {
		return ReleaseStatus{}, ruleError("release_conflict", "站点发布版本已被其他操作更新，请刷新后重试", ErrConflict)
	}
	if errors.Is(err, machinestream.ErrCDNUnavailable) {
		return ReleaseStatus{}, ruleError("machine_unavailable", "节点暂不可接收 CDN 发布", ErrConflict)
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	raw, err := encodeSiteRevision(machineID, published.Revision)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, machineID, "cdn.release.create", key, digest, raw); err != nil {
		return ReleaseStatus{}, err
	}
	if err := recordAudit(ctx, tx, platformScopeID, actor, "cdn.release.create", machineID, digest[:]); err != nil {
		return ReleaseStatus{}, err
	}
	status, err := loadReleaseStatusTx(ctx, tx, machine, published.Revision)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err := tx.Commit(); err != nil {
		return ReleaseStatus{}, err
	}
	return status, nil
}
