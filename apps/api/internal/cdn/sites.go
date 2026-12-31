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
	"unicode/utf8"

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

func idParameters(ids []string) (string, []any) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(ids)), ","), args
}

func loadOrigins(ctx context.Context, tx *sql.Tx, versionID string) ([]Origin, error) {
	if versionID == "" {
		return []Origin{}, nil
	}
	byVersion, err := originsByVersion(ctx, tx, []string{versionID})
	return byVersion[versionID], err
}

func originsByVersion(ctx context.Context, tx *sql.Tx, ids []string) (map[string][]Origin, error) {
	out := make(map[string][]Origin, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	for _, id := range ids {
		out[id] = []Origin{}
	}
	params, args := idParameters(ids)
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(version_id)),IF(http3,'h3',scheme) AS transport,
 host,port,weight,COALESCE(tls_name,''),COALESCE(host_header,'')
 FROM origins WHERE version_id IN (`+params+`) ORDER BY version_id,transport,host,port,host_header,weight,tls_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var origin Origin
		if err := rows.Scan(&id, &origin.Scheme, &origin.Host, &origin.Port, &origin.Weight, &origin.TLSName, &origin.HostHeader); err != nil {
			return nil, err
		}
		out[id] = append(out[id], origin)
	}
	return out, rows.Err()
}

func loadDomains(ctx context.Context, tx *sql.Tx, siteID string) ([]Domain, error) {
	bySite, err := domainsBySite(ctx, tx, []string{siteID})
	return bySite[siteID], err
}

func domainsBySite(ctx context.Context, tx *sql.Tx, ids []string) (map[string][]Domain, error) {
	out := make(map[string][]Domain, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	for _, id := range ids {
		out[id] = []Domain{}
	}
	params, args := idParameters(ids)
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(site_id)),LOWER(HEX(id)),CONVERT(canonical_name USING utf8mb4),
 verified_at IS NOT NULL,
 DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 COALESCE(DATE_FORMAT(verified_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'')
 FROM domain_claims WHERE site_id IN (`+params+`) AND released_at IS NULL
 ORDER BY site_id,canonical_name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var domain Domain
		if err := rows.Scan(&id, &domain.ID, &domain.Domain, &domain.Verified, &domain.ExpiresAt, &domain.VerifiedAt); err != nil {
			return nil, err
		}
		out[id] = append(out[id], domain)
	}
	return out, rows.Err()
}

func loadSiteTx(ctx context.Context, tx *sql.Tx, siteID string) (Site, error) {
	sites, err := loadSitesTx(ctx, tx, "WHERE id=UNHEX(?)", []any{siteID}, "", 1)
	if err != nil {
		return Site{}, err
	}
	if len(sites) == 0 {
		return Site{}, ErrNotFound
	}
	return sites[0], nil
}

// Fetch the bounded page first, then hydrate both collections in two queries.
// Legacy config references may lack a version ID. Use the latest snapshot for those rows.
func loadSitesTx(ctx context.Context, tx *sql.Tx, where string, args []any, after string, limit int) ([]Site, error) {
	if after != "" {
		where += " AND id>UNHEX(?)"
		args = append(args, after)
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(project_id)),LOWER(HEX(entitlement_id)),
 label,enabled,revision,COALESCE(LOWER(HEX(IF(OCTET_LENGTH(config_ref)=16,config_ref,
 (SELECT v.id FROM site_versions v WHERE v.site_id=cdn_sites.id ORDER BY v.revision DESC LIMIT 1)))), '')
 FROM cdn_sites `+where+` ORDER BY id LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sites := make([]Site, 0, limit)
	ids := make([]string, 0, limit)
	versions := make([]string, 0, limit)
	for rows.Next() {
		var site Site
		var version string
		if err := rows.Scan(&site.ID, &site.ProjectID, &site.EntitlementID, &site.Label, &site.Enabled, &site.Revision, &version); err != nil {
			return nil, err
		}
		sites = append(sites, site)
		ids = append(ids, site.ID)
		versions = append(versions, version)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	domains, err := domainsBySite(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	origins, err := originsByVersion(ctx, tx, versions)
	if err != nil {
		return nil, err
	}
	for i := range sites {
		site := &sites[i]
		site.Origins = origins[versions[i]]
		site.Domains = domains[site.ID]
		for _, d := range site.Domains {
			if site.Domain == "" || d.Verified {
				site.Domain = d.Domain
			}
			if d.Verified {
				break
			}
		}
		site.State = siteState(site.Enabled, site.Domains)
	}
	return sites, nil
}

func nullString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func advanceSite(ctx context.Context, tx *sql.Tx, siteID string, old Site, label string, enabled bool, origins []Origin, overrideWAF []wafBindingRef) (Change, error) {
	oldRevision, err := strconv.ParseUint(old.Revision, 10, 64)
	if err != nil {
		return Change{}, ErrInvalid
	}
	if oldRevision == ^uint64(0) {
		return Change{}, ErrConflict
	}
	newRevision := oldRevision + 1
	verified := sortedVerifiedDomains(old.Domains)
	bindings := overrideWAF
	if bindings == nil {
		var oldVersionID string
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM site_versions
 WHERE site_id=UNHEX(?) AND revision=?`, siteID, oldRevision).Scan(&oldVersionID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Change{}, err
		}
		if err == nil {
			bindings, err = loadVersionBindingsTx(ctx, tx, oldVersionID)
			if err != nil {
				return Change{}, err
			}
		}
	}
	versionID, _, err := insertSnapshotVersion(ctx, tx, siteID, newRevision, oldRevision, label, enabled, verified, origins, bindings)
	if err != nil {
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
	return s.ProjectSites(actor, project).CreateSite(ctx, key, input)
}

func (op SiteOperations) CreateSite(ctx context.Context, key string, input CreateSiteInput) (SiteCreated, error) {
	s, actor := op.service, op.actor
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
	project, projectAccess, err := op.authorizeCreate(ctx, tx, input.EntitlementID)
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
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_sites
 (id,project_id,entitlement_id,kind,revision,config_ref,label,enabled)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'cdn',1,?,'',TRUE)`, siteID, project, input.EntitlementID, []byte{})
	if err != nil {
		return SiteCreated{}, err
	}
	versionID, _, err := insertSnapshotVersion(ctx, tx, siteID, 1, 0, "", true, nil, origins, nil)
	if err != nil {
		return SiteCreated{}, err
	}
	versionBytes, err := hexBytes(versionID)
	if err != nil {
		return SiteCreated{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE cdn_sites SET config_ref=? WHERE id=UNHEX(?) AND revision=1`, versionBytes, siteID)
	if err != nil {
		return SiteCreated{}, err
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
	return loadSitesTx(ctx, tx, "WHERE project_id=UNHEX(?)", []any{project}, after, limit+1)
}

func (s *Service) GetSite(ctx context.Context, actor, project, siteID string) (Site, error) {
	return s.ProjectSites(actor, project).GetSite(ctx, siteID)
}

func (op SiteOperations) GetSite(ctx context.Context, siteID string) (Site, error) {
	if !validID(op.actor) || !validID(siteID) {
		return Site{}, ErrInvalid
	}
	tx, err := op.service.begin(ctx, false)
	if err != nil {
		return Site{}, err
	}
	defer tx.Rollback()
	project, _, err := op.authorize(ctx, tx, siteID, false)
	if err != nil {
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
	return s.ProjectSites(actor, project).UpdateSite(ctx, siteID, key, ifMatch, input)
}

func (op SiteOperations) UpdateSite(ctx context.Context, siteID, key, ifMatch string, input UpdateSiteInput) (Change, error) {
	s, actor := op.service, op.actor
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
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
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
	if op.staff && ifMatch == "*" || !validIfMatch(ifMatch, revision) {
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
	change, err := advanceSite(ctx, tx, siteID, site, label, enabled, site.Origins, nil)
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
	return s.ProjectSites(actor, project).UpdateOrigins(ctx, siteID, key, ifMatch, input)
}

func (op SiteOperations) UpdateOrigins(ctx context.Context, siteID, key, ifMatch string, input []OriginInput) (Change, error) {
	s, actor := op.service, op.actor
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
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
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
	if op.staff && ifMatch == "*" || !validIfMatch(ifMatch, revision) {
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
	change, err := advanceSite(ctx, tx, siteID, site, site.Label, site.Enabled, origins, nil)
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
	return s.ProjectSites(actor, project).VersionsPage(ctx, siteID, after, limit)
}

func (op SiteOperations) VersionsPage(ctx context.Context, siteID, after string, limit int) ([]Version, error) {
	s, actor := op.service, op.actor
	if !validID(actor) || !validID(siteID) || limit < 1 || limit > 100 {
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
	project, _, err := op.authorize(ctx, tx, siteID, false)
	if err != nil {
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
	query := "SELECT revision,state,LOWER(HEX(digest)) FROM site_versions WHERE site_id=UNHEX(?)"
	if op.staff {
		query += " AND (?=0 OR revision<?) ORDER BY revision DESC LIMIT ?"
	} else {
		query += " AND (?=0 OR revision>?) ORDER BY revision LIMIT ?"
	}
	rows, err := tx.QueryContext(ctx, query, siteID, afterRevision, afterRevision, limit+1)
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
	return s.SearchAdminSites(ctx, actor, "", "", after, limit)
}

func (s *Service) SearchAdminSites(ctx context.Context, actor, search, state, after string, limit int) ([]Site, error) {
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
	where := "WHERE 1=1"
	var args []any
	if search != "" {
		if !utf8.ValidString(search) || utf8.RuneCountInString(search) > 256 {
			return nil, ErrInvalid
		}
		term := strings.ToLower(search)
		where += ` AND (INSTR(LOWER(label),?) OR INSTR(LOWER(HEX(id)),?) OR INSTR(LOWER(HEX(project_id)),?) OR EXISTS(
 SELECT 1 FROM domain_claims d WHERE d.site_id=cdn_sites.id AND d.released_at IS NULL AND INSTR(d.canonical_name,?)))`
		args = append(args, term, term, term, term)
	}
	const verified = `EXISTS(SELECT 1 FROM domain_claims d WHERE d.site_id=cdn_sites.id AND d.released_at IS NULL AND d.verified_at IS NOT NULL)`
	switch state {
	case "disabled":
		where += " AND enabled=0"
	case "configured":
		where += " AND enabled=1 AND " + verified
	case "pending_domain":
		where += " AND enabled=1 AND NOT " + verified
	case "":
	default:
		return nil, ErrInvalid
	}
	return loadSitesTx(ctx, tx, where, args, after, limit+1)
}
