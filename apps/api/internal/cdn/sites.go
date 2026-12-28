package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-sql-driver/mysql"
)

type UpdateSiteInput struct {
	Label   *string
	Enabled *bool
}

func hexBytes(value string) ([]byte, error) {
	if !validID(value) {
		return nil, ErrInvalid
	}
	return hex.DecodeString(value)
}

func originsFingerprint(origins []Origin) string {
	var b strings.Builder
	for _, origin := range origins {
		fmt.Fprintf(&b, "%s|%s|%s|%d|%d|%s\n", origin.Scheme, origin.Host, origin.HostHeader, origin.Port, origin.Weight, origin.TLSName)
	}
	return b.String()
}

func sameOrigins(a, b []Origin) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func siteState(enabled bool, domains []Domain) string {
	if !enabled {
		return "disabled"
	}
	for _, domain := range domains {
		if domain.Verified {
			return "configured"
		}
	}
	return "pending_domain"
}

func loadOrigins(ctx context.Context, tx *sql.Tx, versionID string) ([]Origin, error) {
	if versionID == "" {
		return []Origin{}, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT scheme,host,port,weight,COALESCE(tls_name,''),COALESCE(host_header,'')
 FROM origins WHERE version_id=UNHEX(?) ORDER BY scheme,host,port,weight,tls_name,host_header`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	origins := make([]Origin, 0)
	for rows.Next() {
		var origin Origin
		var port uint16
		if err := rows.Scan(&origin.Scheme, &origin.Host, &port, &origin.Weight, &origin.TLSName, &origin.HostHeader); err != nil {
			return nil, err
		}
		origin.Port = uint32(port)
		origins = append(origins, origin)
	}
	return origins, rows.Err()
}

func loadDomains(ctx context.Context, tx *sql.Tx, siteID string) ([]Domain, error) {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),CONVERT(canonical_name USING utf8mb4),
 verified_at IS NOT NULL,
 DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 COALESCE(DATE_FORMAT(verified_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM domain_claims WHERE site_id=UNHEX(?) AND released_at IS NULL
 ORDER BY canonical_name`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	domains := make([]Domain, 0)
	for rows.Next() {
		var domain Domain
		if err := rows.Scan(&domain.ID, &domain.Domain, &domain.Verified, &domain.ExpiresAt, &domain.VerifiedAt); err != nil {
			return nil, err
		}
		domains = append(domains, domain)
	}
	return domains, rows.Err()
}

func loadSiteTx(ctx context.Context, tx *sql.Tx, siteID string) (Site, error) {
	var site Site
	var versionHex string
	var revision uint64
	var configRaw []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),LOWER(HEX(entitlement_id)),
 label,enabled,revision,config_ref FROM cdn_sites WHERE id=UNHEX(?)`, siteID).
		Scan(&site.ID, &site.ProjectID, &site.EntitlementID, &site.Label, &site.Enabled, &revision, &configRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return Site{}, ErrNotFound
	}
	if err != nil {
		return Site{}, err
	}
	site.Revision = strconv.FormatUint(revision, 10)
	domains, err := loadDomains(ctx, tx, siteID)
	if err != nil {
		return Site{}, err
	}
	site.Domains = domains
	if len(domains) > 0 {
		site.Domain = domains[0].Domain
		for _, domain := range domains {
			if domain.Verified {
				site.Domain = domain.Domain
				break
			}
		}
	}
	if len(configRaw) == 16 {
		versionHex = hex.EncodeToString(configRaw)
	} else {
		// Older development rows may not yet carry a version pointer. The
		// latest immutable version is still a safe read-only fallback.
		err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM site_versions
 WHERE site_id=UNHEX(?) ORDER BY revision DESC LIMIT 1`, siteID).Scan(&versionHex)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Site{}, err
		}
	}
	origins, err := loadOrigins(ctx, tx, versionHex)
	if err != nil {
		return Site{}, err
	}
	site.Origins = origins
	site.State = siteState(site.Enabled, site.Domains)
	return site, nil
}

func insertVersion(ctx context.Context, tx *sql.Tx, siteID string, revision, base uint64, digest [32]byte, origins []Origin) (string, error) {
	versionID, err := newID()
	if err != nil {
		return "", err
	}
	ref := []byte("cdn-config:" + hex.EncodeToString(digest[:]))
	_, err = tx.ExecContext(ctx, `INSERT INTO site_versions
 (id,site_id,revision,base_rev,digest,config_ref,state)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?, 'draft')`, versionID, siteID, revision, base, digest[:], ref)
	if err != nil {
		return "", err
	}
	for _, origin := range origins {
		originID, err := newID()
		if err != nil {
			return "", err
		}
		tlsName := nullString(origin.TLSName)
		_, err = tx.ExecContext(ctx, `INSERT INTO origins
 (id,version_id,scheme,host,port,host_header,tls_name,weight,probe_path)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,?, '/')`, originID, versionID, origin.Scheme, origin.Host, uint16(origin.Port), origin.HostHeader, tlsName, origin.Weight)
		if err != nil {
			return "", err
		}
	}
	return versionID, nil
}

func nullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func advanceSite(ctx context.Context, tx *sql.Tx, siteID string, old Site, label string, enabled bool, origins []Origin, actionDigest [32]byte) (Change, error) {
	oldRevision, err := strconv.ParseUint(old.Revision, 10, 64)
	if err != nil {
		return Change{}, ErrInvalid
	}
	if oldRevision == ^uint64(0) {
		return Change{}, ErrConflict
	}
	newRevision := oldRevision + 1
	verified := sortedVerifiedDomains(old.Domains)
	digest := digestOfSnapshot(label, enabled, verified, origins)
	versionID, err := insertVersion(ctx, tx, siteID, newRevision, oldRevision, digest, origins)
	if err != nil {
		return Change{}, err
	}
	var oldVersionID string
	if err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM site_versions
 WHERE site_id=UNHEX(?) AND revision=?`, siteID, oldRevision).Scan(&oldVersionID); err == nil {
		rows, queryErr := tx.QueryContext(ctx, `SELECT policy_id,priority,mode_key FROM waf_bindings
 WHERE version_id=UNHEX(?) ORDER BY priority`, oldVersionID)
		if queryErr != nil {
			return Change{}, queryErr
		}
		type copiedBinding struct {
			policy   []byte
			priority uint32
			mode     string
		}
		var copied []copiedBinding
		for rows.Next() {
			var item copiedBinding
			if scanErr := rows.Scan(&item.policy, &item.priority, &item.mode); scanErr != nil {
				rows.Close()
				return Change{}, scanErr
			}
			copied = append(copied, item)
		}
		if scanErr := rows.Err(); scanErr != nil {
			rows.Close()
			return Change{}, scanErr
		}
		if err = rows.Close(); err != nil {
			return Change{}, err
		}
		for _, item := range copied {
			bindingID, idErr := newID()
			if idErr != nil {
				return Change{}, idErr
			}
			if _, execErr := tx.ExecContext(ctx, `INSERT INTO waf_bindings(id,version_id,policy_id,priority,mode_key)
 VALUES(UNHEX(?),UNHEX(?),?,?,?)`, bindingID, versionID, item.policy, item.priority, item.mode); execErr != nil {
				return Change{}, execErr
			}
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Change{}, err
	}
	rawVersion, err := hexBytes(versionID)
	if err != nil {
		return Change{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE cdn_sites SET revision=?,config_ref=?,label=?,enabled=?
 WHERE id=UNHEX(?) AND revision=?`, newRevision, rawVersion, label, enabled, siteID, oldRevision)
	if err != nil {
		return Change{}, err
	}
	if err := requireOne(result); err != nil {
		return Change{}, err
	}
	return Change{SiteID: siteID, Revision: newRevision}, nil
}

func requireOne(result sql.Result) error {
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func isDuplicate(err error) bool {
	var dbErr *mysql.MySQLError
	return errors.As(err, &dbErr) && dbErr.Number == 1062
}

func (s *Service) CreateSite(ctx context.Context, actor, project, key string, input CreateSiteInput) (SiteCreated, error) {
	if !validKey(key) || !validID(input.EntitlementID) {
		return SiteCreated{}, ErrInvalid
	}
	domain, err := normalizeDomain(input.Domain)
	if err != nil {
		return SiteCreated{}, err
	}
	origins, err := normalizeOrigins(input.Origins)
	if err != nil {
		return SiteCreated{}, err
	}
	digest := sha256.Sum256([]byte("cdn.site.create|" + input.EntitlementID + "|" + domain + "|" + originsFingerprint(origins)))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return SiteCreated{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return SiteCreated{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, project, "cdn.site.create", key, digest, true); err != nil {
		return SiteCreated{}, err
	} else if found {
		if len(result) != 16 {
			return SiteCreated{}, ErrConflict
		}
		site, err := loadSiteTx(ctx, tx, hex.EncodeToString(result))
		if err != nil {
			return SiteCreated{}, err
		}
		if site.ProjectID != project {
			return SiteCreated{}, ErrNotFound
		}
		return SiteCreated{Site: site}, nil
	}

	var active int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM entitlements e
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND e.project_id=UNHEX(?) AND e.kind='cdn' AND e.state='active'
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) FOR UPDATE`, input.EntitlementID, project).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteCreated{}, ErrNotFound
	}
	if err != nil {
		return SiteCreated{}, err
	}

	var existingID string
	var verified, expired bool
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),
 verified_at IS NOT NULL, expires_at<=UTC_TIMESTAMP(6)
 FROM domain_claims WHERE canonical_name=? AND live_slot=1 FOR UPDATE`, []byte(domain)).
		Scan(&existingID, &verified, &expired)
	if err == nil {
		if !expired || verified {
			return SiteCreated{}, ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_claims SET released_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)`, existingID); err != nil {
			return SiteCreated{}, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return SiteCreated{}, err
	}

	siteID, err := newID()
	if err != nil {
		return SiteCreated{}, err
	}
	versionID, err := newID()
	if err != nil {
		return SiteCreated{}, err
	}
	versionBytes, err := hexBytes(versionID)
	if err != nil {
		return SiteCreated{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_sites
 (id,project_id,entitlement_id,kind,revision,config_ref,label,enabled)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'cdn',1,?,'',TRUE)`, siteID, project, input.EntitlementID, versionBytes)
	if err != nil {
		return SiteCreated{}, err
	}
	snapshot := digestOfSnapshot("", true, nil, origins)
	ref := []byte("cdn-config:" + hex.EncodeToString(snapshot[:]))
	_, err = tx.ExecContext(ctx, `INSERT INTO site_versions
 (id,site_id,revision,base_rev,digest,config_ref,state)
 VALUES(UNHEX(?),UNHEX(?),1,0,?,?,'draft')`, versionID, siteID, snapshot[:], ref)
	if err != nil {
		return SiteCreated{}, err
	}
	for _, origin := range origins {
		originID, err := newID()
		if err != nil {
			return SiteCreated{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO origins
 (id,version_id,scheme,host,port,host_header,tls_name,weight,probe_path)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,?, '/')`, originID, versionID, origin.Scheme, origin.Host,
			uint16(origin.Port), origin.HostHeader, nullString(origin.TLSName), origin.Weight)
		if err != nil {
			return SiteCreated{}, err
		}
	}
	claim, err := insertClaim(ctx, tx, siteID, domain)
	if err != nil {
		return SiteCreated{}, err
	}
	rawSite, _ := hexBytes(siteID)
	if err := saveIdempotency(ctx, tx, actor, project, "cdn.site.create", key, digest, rawSite); err != nil {
		return SiteCreated{}, err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.site.create", siteID, digest[:]); err != nil {
		return SiteCreated{}, err
	}
	if err := tx.Commit(); err != nil {
		return SiteCreated{}, err
	}
	return SiteCreated{Site: Site{ID: siteID, ProjectID: project, EntitlementID: input.EntitlementID,
		Domain: domain, Domains: []Domain{{ID: claim.ClaimID, Domain: domain, ExpiresAt: claim.ExpiresAt}}, Origins: origins,
		Enabled: true, Revision: "1", State: "pending_domain"}, Challenge: &claim}, nil
}

func (s *Service) SitesPage(ctx context.Context, actor, project, after string, limit int) ([]Site, error) {
	if !validID(actor) || !validID(project) || limit < 1 || limit > 100 || after != "" && !validID(after) {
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
	ids, err := siteIDs(ctx, tx, `WHERE project_id=UNHEX(?)`, []any{project}, after, limit+1)
	if err != nil {
		return nil, err
	}
	sites := make([]Site, 0, len(ids))
	for _, id := range ids {
		site, err := loadSiteTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, nil
}

func siteIDs(ctx context.Context, tx *sql.Tx, where string, args []any, after string, limit int) ([]string, error) {
	query := `SELECT LOWER(HEX(id)) FROM cdn_sites ` + where
	queryArgs := append([]any{}, args...)
	if after != "" {
		query += ` AND id>UNHEX(?)`
		queryArgs = append(queryArgs, after)
	}
	query += ` ORDER BY id LIMIT ?`
	queryArgs = append(queryArgs, limit)
	rows, err := tx.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Service) GetSite(ctx context.Context, actor, project, siteID string) (Site, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) {
		return Site{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Site{}, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return Site{}, err
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return Site{}, err
	}
	if site.ProjectID != project {
		return Site{}, ErrNotFound
	}
	return site, nil
}

func (s *Service) UpdateSite(ctx context.Context, actor, project, siteID, key, ifMatch string, input UpdateSiteInput) (Change, error) {
	if !validKey(key) || !validID(siteID) || input.Label == nil && input.Enabled == nil {
		return Change{}, ErrInvalid
	}
	if input.Label != nil {
		label, err := normalizeLabel(*input.Label)
		if err != nil {
			return Change{}, err
		}
		input.Label = &label
	}
	digest := sha256.Sum256([]byte("cdn.site.update|" + siteID + "|" + optionalString(input.Label) + "|" + optionalBool(input.Enabled)))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Change{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return Change{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, project, "cdn.site.update", key, digest, true); err != nil {
		return Change{}, err
	} else if found {
		site, revision, err := decodeSiteRevision(result)
		if err != nil || site != siteID {
			return Change{}, ErrConflict
		}
		return Change{SiteID: site, Revision: revision}, nil
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`, siteID, project).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	if !validIfMatch(ifMatch, revision) {
		return Change{}, ErrPrecondition
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return Change{}, err
	}
	label, enabled := site.Label, site.Enabled
	if input.Label != nil {
		label = *input.Label
	}
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if label == site.Label && enabled == site.Enabled {
		raw, _ := encodeSiteRevision(siteID, revision)
		if err := saveIdempotency(ctx, tx, actor, project, "cdn.site.update", key, digest, raw); err != nil {
			return Change{}, err
		}
		if err := tx.Commit(); err != nil {
			return Change{}, err
		}
		return Change{SiteID: siteID, Revision: revision}, nil
	}
	change, err := advanceSite(ctx, tx, siteID, site, label, enabled, site.Origins, digest)
	if err != nil {
		return Change{}, err
	}
	raw, _ := encodeSiteRevision(change.SiteID, change.Revision)
	if err := saveIdempotency(ctx, tx, actor, project, "cdn.site.update", key, digest, raw); err != nil {
		return Change{}, err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.site.update", siteID, digest[:]); err != nil {
		return Change{}, err
	}
	if err := tx.Commit(); err != nil {
		return Change{}, err
	}
	return change, nil
}

func optionalString(value *string) string {
	if value == nil {
		return "-"
	}
	return "s:" + *value
}

func optionalBool(value *bool) string {
	if value == nil {
		return "-"
	}
	return "b:" + strconv.FormatBool(*value)
}

func (s *Service) UpdateOrigins(ctx context.Context, actor, project, siteID, key, ifMatch string, input []OriginInput) (Change, error) {
	if !validKey(key) || !validID(siteID) {
		return Change{}, ErrInvalid
	}
	origins, err := normalizeOrigins(input)
	if err != nil {
		return Change{}, err
	}
	digest := sha256.Sum256([]byte("cdn.origin.put|" + siteID + "|" + originsFingerprint(origins)))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Change{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return Change{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, project, "cdn.origin.put", key, digest, true); err != nil {
		return Change{}, err
	} else if found {
		site, revision, err := decodeSiteRevision(result)
		if err != nil || site != siteID {
			return Change{}, ErrConflict
		}
		return Change{SiteID: site, Revision: revision}, nil
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`, siteID, project).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	if !validIfMatch(ifMatch, revision) {
		return Change{}, ErrPrecondition
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return Change{}, err
	}
	if sameOrigins(origins, site.Origins) {
		raw, _ := encodeSiteRevision(siteID, revision)
		if err := saveIdempotency(ctx, tx, actor, project, "cdn.origin.put", key, digest, raw); err != nil {
			return Change{}, err
		}
		if err := tx.Commit(); err != nil {
			return Change{}, err
		}
		return Change{SiteID: siteID, Revision: revision}, nil
	}
	change, err := advanceSite(ctx, tx, siteID, site, site.Label, site.Enabled, origins, digest)
	if err != nil {
		return Change{}, err
	}
	raw, _ := encodeSiteRevision(change.SiteID, change.Revision)
	if err := saveIdempotency(ctx, tx, actor, project, "cdn.origin.put", key, digest, raw); err != nil {
		return Change{}, err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.origin.put", siteID, digest[:]); err != nil {
		return Change{}, err
	}
	if err := tx.Commit(); err != nil {
		return Change{}, err
	}
	return change, nil
}

func (s *Service) VersionsPage(ctx context.Context, actor, project, siteID, after string, limit int) ([]Version, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	var afterRevision uint64
	if after != "" {
		var err error
		afterRevision, err = strconv.ParseUint(after, 10, 64)
		if err != nil {
			return nil, ErrInvalid
		}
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
	rows, err := tx.QueryContext(ctx, `SELECT revision,state,LOWER(HEX(digest)) FROM site_versions
 WHERE site_id=UNHEX(?) AND (?=0 OR revision>?) ORDER BY revision LIMIT ?`, siteID, afterRevision, afterRevision, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := make([]Version, 0, limit+1)
	for rows.Next() {
		var revision uint64
		var version Version
		if err := rows.Scan(&revision, &version.State, &version.Digest); err != nil {
			return nil, err
		}
		version.Revision = strconv.FormatUint(revision, 10)
		versions = append(versions, version)
	}
	return versions, rows.Err()
}

func (s *Service) AdminSitesPage(ctx context.Context, actor, after string, limit int) ([]Site, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	ids, err := siteIDs(ctx, tx, ``, nil, after, limit+1)
	if err != nil {
		return nil, err
	}
	sites := make([]Site, 0, len(ids))
	for _, id := range ids {
		site, err := loadSiteTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		sites = append(sites, site)
	}
	return sites, nil
}
