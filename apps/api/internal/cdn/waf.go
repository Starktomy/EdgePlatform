package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

const maxWAFRules = 128

type RuleInput struct {
	Priority   uint32 `json:"priority"`
	Kind       string `json:"kind"`
	Expression string `json:"expression"`
	Action     string `json:"action"`
}

type WAFPolicyView struct {
	ID        string      `json:"id"`
	Name      string      `json:"name"`
	Revision  string      `json:"revision"`
	Mode      string      `json:"mode"`
	Rules     []RuleInput `json:"rules"`
	ProjectID string      `json:"project_id,omitempty"`
}

type WAFBindingView struct {
	PolicyID string `json:"policy_id"`
	Mode     string `json:"mode"`
	Revision string `json:"revision"`
}

func normalizeWAFPolicyCursor(after string) error {
	if after != "" && !validID(after) {
		return ErrInvalid
	}
	return nil
}

func loadWAFPolicyPageTx(ctx context.Context, tx *sql.Tx, projectID, after string, limit int) ([]WAFPolicyView, error) {
	if limit < 1 || limit > 100 || normalizeWAFPolicyCursor(after) != nil {
		return nil, ErrInvalid
	}
	query := `SELECT LOWER(HEX(p.id)),p.name,p.revision,p.mode_key,p.rules,COALESCE(LOWER(HEX(p.project_id)),'')
 FROM waf_policies p WHERE 1=1`
	args := make([]any, 0, 3)
	if projectID != "all" {
		query += ` AND (p.project_id IS NULL OR p.project_id=UNHEX(?))`
		args = append(args, projectID)
	}
	if after != "" {
		query += ` AND p.id>UNHEX(?)`
		args = append(args, after)
	}
	query += ` ORDER BY p.id LIMIT ?`
	args = append(args, limit+1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]WAFPolicyView, 0, limit+1)
	for rows.Next() {
		var item WAFPolicyView
		var revision uint64
		var rules []byte
		if err := rows.Scan(&item.ID, &item.Name, &revision, &item.Mode, &rules, &item.ProjectID); err != nil {
			return nil, err
		}
		if json.Unmarshal(rules, &item.Rules) != nil {
			return nil, ErrInvalid
		}
		item.Revision = strconv.FormatUint(revision, 10)
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) AdminWAFPoliciesPage(ctx context.Context, actor, after string, limit int) ([]WAFPolicyView, error) {
	if !validID(actor) {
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
	return loadWAFPolicyPageTx(ctx, tx, "all", after, limit)
}

func (s *Service) ProjectWAFPoliciesPage(ctx context.Context, actor, project, after string, limit int) ([]WAFPolicyView, error) {
	if !validID(actor) || !validID(project) {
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
	return loadWAFPolicyPageTx(ctx, tx, project, after, limit)
}

func (s *Service) siteWAFTx(ctx context.Context, tx *sql.Tx, siteID string) (WAFBindingView, error) {
	var view WAFBindingView
	var revision uint64
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(w.policy_id)),w.mode_key,s.revision
 FROM cdn_sites s JOIN site_versions v ON v.id=s.config_ref
 JOIN waf_bindings w ON w.version_id=v.id
 WHERE s.id=UNHEX(?) ORDER BY w.priority LIMIT 1`, siteID).Scan(&view.PolicyID, &view.Mode, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	view.Revision = strconv.FormatUint(revision, 10)
	return view, nil
}

func (s *Service) GetSiteWAF(ctx context.Context, actor, project, siteID string) (WAFBindingView, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) {
		return WAFBindingView{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return WAFBindingView{}, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return WAFBindingView{}, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?)`, siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	return s.siteWAFTx(ctx, tx, siteID)
}

func (s *Service) AdminSiteWAF(ctx context.Context, actor, siteID string) (WAFBindingView, error) {
	if !validID(actor) || !validID(siteID) {
		return WAFBindingView{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return WAFBindingView{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return WAFBindingView{}, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?)`, siteID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	return s.siteWAFTx(ctx, tx, siteID)
}

func normalizeWAFMode(mode string) (string, error) {
	if mode == "" {
		return "enforce", nil
	}
	if mode != "enforce" && mode != "observe" {
		return "", ErrInvalid
	}
	return mode, nil
}

func normalizeWAFRules(input []RuleInput) ([]RuleInput, error) {
	if len(input) == 0 || len(input) > maxWAFRules {
		return nil, ErrInvalid
	}
	out := make([]RuleInput, 0, len(input))
	priorities := make(map[uint32]bool, len(input))
	for _, rule := range input {
		if rule.Priority > 1_000_000 || priorities[rule.Priority] || len(rule.Expression) == 0 || len(rule.Expression) > 512 ||
			!utf8.ValidString(rule.Expression) || strings.IndexFunc(rule.Expression, unicode.IsControl) >= 0 {
			return nil, ErrInvalid
		}
		rule.Kind = strings.ToLower(strings.TrimSpace(rule.Kind))
		rule.Action = strings.ToLower(strings.TrimSpace(rule.Action))
		if rule.Action != "block" && rule.Action != "log" {
			return nil, ErrInvalid
		}
		switch rule.Kind {
		case "path_prefix":
			if !strings.HasPrefix(rule.Expression, "/") || strings.Contains(rule.Expression, "*") || !validPathPolicy(rule.Expression) {
				return nil, ErrInvalid
			}
		case "query_pair":
			key, value, ok := strings.Cut(rule.Expression, "=")
			if !ok || key == "" || len(key) > 96 || len(value) > 256 || !validToken(key) || strings.ContainsAny(value, "&#\x00") {
				return nil, ErrInvalid
			}
		case "header_contains":
			name, value, ok := strings.Cut(rule.Expression, ":")
			name = strings.ToLower(name)
			if !ok || value == "" || len(name) > 96 || len(value) > 256 || !validToken(name) || strings.ContainsAny(value, "\r\n\x00") {
				return nil, ErrInvalid
			}
			rule.Expression = name + ":" + value
		case "client_cidr":
			prefix, err := netip.ParsePrefix(rule.Expression)
			if err != nil || !prefix.IsValid() || prefix.Addr().IsUnspecified() || prefix.Addr().IsMulticast() || prefix.Addr().Zone() != "" {
				return nil, ErrInvalid
			}
			rule.Expression = prefix.Masked().String()
		case "body_size_gt":
			size, err := strconv.ParseUint(rule.Expression, 10, 32)
			if err != nil || size == 0 || size > 1<<30 {
				return nil, ErrInvalid
			}
			rule.Expression = strconv.FormatUint(size, 10)
		default:
			return nil, ErrInvalid
		}
		priorities[rule.Priority] = true
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out, nil
}

func validToken(value string) bool {
	if value == "" || len(value) > 96 {
		return false
	}
	for _, ch := range value {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= '0' && ch <= '9') && ch != '-' && ch != '_' {
			return false
		}
	}
	return true
}

func (s *Service) CreateWAFPolicy(ctx context.Context, actor, key, name, mode string, rules []RuleInput) (WAFPolicyView, error) {
	name = strings.TrimSpace(name)
	if !validID(actor) || !validKey(key) || name == "" || len(name) > 256 ||
		!utf8.ValidString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return WAFPolicyView{}, ErrInvalid
	}
	mode, err := normalizeWAFMode(mode)
	if err != nil {
		return WAFPolicyView{}, err
	}
	rules, err = normalizeWAFRules(rules)
	if err != nil {
		return WAFPolicyView{}, err
	}
	rulesRaw, _ := json.Marshal(rules)
	digest := sha256.Sum256(append(append([]byte("cdn.waf.create|"+name+"|"+mode+"|"), rulesRaw...), 0))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return WAFPolicyView{}, err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return WAFPolicyView{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return WAFPolicyView{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, platformScopeID, "cdn.waf.create", key, digest, true); err != nil {
		return WAFPolicyView{}, err
	} else if found {
		id, revision, err := decodeSiteRevision(result)
		if err != nil {
			return WAFPolicyView{}, ErrConflict
		}
		return loadWAFPolicyTx(ctx, tx, id, revision)
	}
	var revision uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0)+1 FROM waf_policies
 WHERE project_id IS NULL AND name=? FOR UPDATE`, name).Scan(&revision); err != nil {
		return WAFPolicyView{}, err
	}
	id, err := newID()
	if err != nil {
		return WAFPolicyView{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO waf_policies(id,project_id,name,revision,mode_key,rules)
 VALUES(UNHEX(?),NULL,?,?,?,?)`, id, name, revision, mode, rulesRaw)
	if err != nil {
		return WAFPolicyView{}, err
	}
	result, _ := encodeSiteRevision(id, revision)
	if err = saveIdempotency(ctx, tx, actor, platformScopeID, "cdn.waf.create", key, digest, result); err != nil {
		return WAFPolicyView{}, err
	}
	if err = recordAudit(ctx, tx, platformScopeID, actor, "cdn.waf.create", id, digest[:]); err != nil {
		return WAFPolicyView{}, err
	}
	if err = tx.Commit(); err != nil {
		return WAFPolicyView{}, err
	}
	return WAFPolicyView{ID: id, Name: name, Revision: strconv.FormatUint(revision, 10), Mode: mode, Rules: rules}, nil
}

func loadWAFPolicyTx(ctx context.Context, tx *sql.Tx, id string, revision uint64) (WAFPolicyView, error) {
	var view WAFPolicyView
	var rulesRaw []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),name,revision,mode_key,rules FROM waf_policies
 WHERE id=UNHEX(?) AND revision=?`, id, revision).Scan(&view.ID, &view.Name, &view.Revision, &view.Mode, &rulesRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFPolicyView{}, ErrNotFound
	}
	if err != nil {
		return WAFPolicyView{}, err
	}
	view.Revision = strconv.FormatUint(revision, 10)
	if json.Unmarshal(rulesRaw, &view.Rules) != nil {
		return WAFPolicyView{}, ErrInvalid
	}
	return view, nil
}

func (s *Service) PutSiteWAF(ctx context.Context, actor, project, siteID, key, ifMatch, policyID, mode string) (WAFBindingView, error) {
	if !validID(actor) || !validID(project) || !validID(siteID) || !validID(policyID) || !validKey(key) || !validKey(ifMatch) {
		return WAFBindingView{}, ErrInvalid
	}
	mode, err := normalizeWAFMode(mode)
	if err != nil {
		return WAFBindingView{}, err
	}
	expected, err := strconv.ParseUint(ifMatch, 10, 64)
	if err != nil {
		return WAFBindingView{}, ErrInvalid
	}
	digest := sha256.Sum256([]byte("cdn.waf.bind|" + project + "|" + siteID + "|" + policyID + "|" + mode + "|" + ifMatch))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return WAFBindingView{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return WAFBindingView{}, err
	}
	if err = lockActor(ctx, tx, actor); err != nil {
		return WAFBindingView{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, siteID, "cdn.waf.bind", key, digest, true); err != nil {
		return WAFBindingView{}, err
	} else if found {
		gotSite, revision, err := decodeSiteRevision(result)
		if err != nil || gotSite != siteID {
			return WAFBindingView{}, ErrConflict
		}
		return loadSiteWAFTx(ctx, tx, siteID, revision)
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`,
		siteID, project).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	if revision != expected {
		return WAFBindingView{}, ErrPrecondition
	}
	var policyRevision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM waf_policies
 WHERE id=UNHEX(?) AND (project_id IS NULL OR project_id=UNHEX(?))`, policyID, project).Scan(&policyRevision)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return WAFBindingView{}, err
	}
	change, err := advanceSite(ctx, tx, siteID, site, site.Label, site.Enabled, site.Origins,
		[]wafBindingRef{{PolicyID: policyID, Priority: 0, Mode: mode}})
	if err != nil {
		return WAFBindingView{}, err
	}
	result, _ := encodeSiteRevision(siteID, change.Revision)
	if err = saveIdempotency(ctx, tx, actor, siteID, "cdn.waf.bind", key, digest, result); err != nil {
		return WAFBindingView{}, err
	}
	if err = recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.waf.bind", siteID, digest[:]); err != nil {
		return WAFBindingView{}, err
	}
	if err = tx.Commit(); err != nil {
		return WAFBindingView{}, err
	}
	return WAFBindingView{PolicyID: policyID, Mode: mode, Revision: strconv.FormatUint(change.Revision, 10)}, nil
}

func loadSiteWAFTx(ctx context.Context, tx *sql.Tx, siteID string, revision uint64) (WAFBindingView, error) {
	var view WAFBindingView
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(w.policy_id)),w.mode_key
 FROM site_versions v JOIN waf_bindings w ON w.version_id=v.id
 WHERE v.site_id=UNHEX(?) AND v.revision=? ORDER BY w.priority LIMIT 1`, siteID, revision).
		Scan(&view.PolicyID, &view.Mode)
	if errors.Is(err, sql.ErrNoRows) {
		return WAFBindingView{}, ErrNotFound
	}
	if err != nil {
		return WAFBindingView{}, err
	}
	view.Revision = strconv.FormatUint(revision, 10)
	return view, nil
}

func compileWAFTx(ctx context.Context, tx *sql.Tx, siteID string) (*artifact.WAFPolicy, error) {
	var rulesRaw []byte
	var mode string
	err := tx.QueryRowContext(ctx, `SELECT w.mode_key,p.rules FROM cdn_sites s
 JOIN site_versions v ON v.id=s.config_ref
 JOIN waf_bindings w ON w.version_id=v.id
 JOIN waf_policies p ON p.id=w.policy_id
 WHERE s.id=UNHEX(?) ORDER BY w.priority LIMIT 1`, siteID).Scan(&mode, &rulesRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rules []RuleInput
	if json.Unmarshal(rulesRaw, &rules) != nil {
		return nil, ErrInvalid
	}
	policy := &artifact.WAFPolicy{Mode: mode}
	for _, rule := range rules {
		converted := &artifact.WAFRule{Priority: rule.Priority, Expression: rule.Expression}
		switch rule.Kind {
		case "path_prefix":
			converted.Kind = artifact.WAFRule_PATH_PREFIX
		case "query_pair":
			converted.Kind = artifact.WAFRule_QUERY_PAIR
		case "header_contains":
			converted.Kind = artifact.WAFRule_HEADER_CONTAINS
		case "client_cidr":
			converted.Kind = artifact.WAFRule_CLIENT_CIDR
		case "body_size_gt":
			converted.Kind = artifact.WAFRule_BODY_SIZE_GT
		default:
			return nil, ErrInvalid
		}
		switch rule.Action {
		case "block":
			converted.Action = artifact.WAFRule_BLOCK
		case "log":
			converted.Action = artifact.WAFRule_LOG
		default:
			return nil, ErrInvalid
		}
		policy.Rules = append(policy.Rules, converted)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(policy)
	if err != nil || len(raw) > 256<<10 {
		return nil, ErrInvalid
	}
	return policy, nil
}
