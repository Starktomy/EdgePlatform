// Package tenancy manages organization membership, projects and project roles.
package tenancy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalid  = errors.New("invalid organization request")
	ErrDenied   = errors.New("organization access denied")
	ErrNotFound = errors.New("organization resource not found")
	ErrConflict = errors.New("organization change conflicts")
)

type Member struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	RoleKey string `json:"role_key"`
}

type ProjectRole struct {
	ID      string `json:"id"`
	Email   string `json:"email"`
	RoleKey string `json:"role_key"`
}

type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Service struct{ db *sql.DB }

func New(db *sql.DB) *Service { return &Service{db: db} }

type requestIDKey struct{}

func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

func validID(value string) bool {
	if len(value) != 32 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func rawID(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

func newID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return hex.EncodeToString(id[:])
}

func validKey(key string) bool {
	return len(key) >= 1 && len(key) <= 96 && !strings.ContainsAny(key, " \t\r\n")
}

func normalizeEmail(raw string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	address, err := mail.ParseAddress(email)
	if err != nil || len(email) > 254 || address.Address != email || strings.ContainsAny(email, "\"\\") {
		return "", false
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || len(local) > 64 || !strings.Contains(domain, ".") {
		return "", false
	}
	for _, part := range strings.Split(domain, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", false
		}
		for _, character := range part {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return "", false
			}
		}
	}
	return email, true
}

func validName(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= 96 && strings.IndexFunc(value, unicode.IsControl) < 0
}

func validOrgRole(role string) bool {
	return role == "owner" || role == "admin" || role == "finance" || role == "member"
}

func validProjectRole(role string) bool {
	return role == "owner" || role == "admin" || role == "developer" || role == "reader"
}

func canManage(role string) bool { return role == "owner" || role == "admin" }

func beginRead(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	return db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
}

func authorizeRead(ctx context.Context, tx *sql.Tx, actor, org string) error {
	if !validID(actor) || !validID(org) {
		return ErrInvalid
	}
	var ok int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM memberships m
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.org_id=UNHEX(?) AND m.user_id=UNHEX(?) AND m.audience='customer' AND i.state='active'`, org, actor).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	return err
}

// Every organization mutation first locks the organization row. This makes
// last-owner checks stable across concurrent managers and API replicas.
func authorizeManage(ctx context.Context, tx *sql.Tx, actor, org string) error {
	if !validID(actor) || !validID(org) {
		return ErrInvalid
	}
	var locked []byte
	err := tx.QueryRowContext(ctx, `SELECT id FROM organizations WHERE id=UNHEX(?) FOR UPDATE`, org).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	var role string
	err = tx.QueryRowContext(ctx, `SELECT m.role_key FROM memberships m
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.org_id=UNHEX(?) AND m.user_id=UNHEX(?) AND m.audience='customer' AND i.state='active' FOR UPDATE`, org, actor).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !canManage(role) {
		return ErrDenied
	}
	return err
}

// The caller has locked the organization and verified current management rights.
// Only an existing owner can grant ownership or change another owner's access.
func requireOwner(ctx context.Context, tx *sql.Tx, actor, org string) error {
	var role string
	if err := tx.QueryRowContext(ctx, "SELECT role_key FROM memberships WHERE org_id=UNHEX(?) AND user_id=UNHEX(?)", org, actor).Scan(&role); err != nil {
		return err
	}
	if role != "owner" {
		return ErrDenied
	}
	return nil
}

func authorizeProjectManage(ctx context.Context, tx *sql.Tx, actor, org, project string) error {
	if !validID(project) {
		return ErrInvalid
	}
	if err := authorizeManage(ctx, tx, actor, org); err != nil {
		return err
	}
	var found int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE id=UNHEX(?) AND org_id=UNHEX(?) FOR UPDATE`, project, org).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func changeDigest(parts ...string) [32]byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func replayTx(ctx context.Context, tx *sql.Tx, actor, org, action, key string, digest [32]byte) ([]byte, bool, error) {
	var prior, result []byte
	err := tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key=? AND client_key=? FOR UPDATE`, actor, rawID(org), action, []byte(key)).
		Scan(&prior, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !bytes.Equal(prior, digest[:]) || len(result) == 0 || len(result) > 512 {
		return nil, false, ErrConflict
	}
	return result, true, nil
}

func saveIdempotencyTx(ctx context.Context, tx *sql.Tx, actor, org, action, key string, digest [32]byte, result []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, newID(), actor,
		rawID(org), action, []byte(key), digest[:], result)
	return err
}

func auditID(ctx context.Context) string {
	if value, ok := ctx.Value(requestIDKey{}).(string); ok && validID(value) {
		return value
	}
	return newID()
}

func recordAudit(ctx context.Context, tx *sql.Tx, org, actor, action, resource string, digest [32]byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`, newID(), org,
		rawID(actor), action, resource, auditID(ctx), digest[:])
	return err
}

func (s *Service) MembersPage(ctx context.Context, actor, org, after string, limit int) ([]Member, error) {
	if !validID(org) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := beginRead(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeRead(ctx, tx, actor, org); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.user_id)),CAST(i.email_key AS CHAR),m.role_key
 FROM memberships m JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.org_id=UNHEX(?) AND (?='' OR m.user_id>UNHEX(?))
 ORDER BY m.user_id LIMIT ?`, org, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]Member, 0, limit+1)
	for rows.Next() {
		var item Member
		if err = rows.Scan(&item.ID, &item.Email, &item.RoleKey); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Service) AddMember(ctx context.Context, actor, org, key, email, role string) (string, error) {
	normalized, ok := normalizeEmail(email)
	if !ok || !validKey(key) || !validOrgRole(role) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeManage(ctx, tx, actor, org); err != nil {
		return "", err
	}
	if role == "owner" {
		if err = requireOwner(ctx, tx, actor, org); err != nil {
			return "", err
		}
	}
	digest := changeDigest("member.add", normalized, role)
	if result, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.member.add", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return hex.EncodeToString(result), tx.Commit()
	}
	var user string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM identities
 WHERE audience='customer' AND state='active' AND email_key=?`, []byte(normalized)).Scan(&user)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	var priorRole string
	err = tx.QueryRowContext(ctx, `SELECT role_key FROM memberships WHERE org_id=UNHEX(?) AND user_id=UNHEX(?) FOR UPDATE`, org, user).Scan(&priorRole)
	if err == nil {
		if priorRole != role {
			return "", ErrConflict
		}
		if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.member.add", key, digest, rawID(user)); err != nil {
			return "", err
		}
		if err = tx.Commit(); err != nil {
			return "", err
		}
		return user, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO memberships(org_id,user_id,audience,role_key) VALUES(UNHEX(?),UNHEX(?),'customer',?)`, org, user, role); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, org, actor, "tenancy.member.add", user, digest); err != nil {
		return "", err
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.member.add", key, digest, rawID(user)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return user, nil
}

func otherActiveOwnerExistsTx(ctx context.Context, tx *sql.Tx, org, excludeMember string) (bool, error) {
	var exists bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM memberships m JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.org_id=UNHEX(?) AND m.user_id<>UNHEX(?) AND m.role_key='owner' AND i.state='active')`, org, excludeMember).Scan(&exists)
	return exists, err
}

func (s *Service) SetMemberRole(ctx context.Context, actor, org, key, member, role string) (string, error) {
	if !validID(member) || !validKey(key) || !validOrgRole(role) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeManage(ctx, tx, actor, org); err != nil {
		return "", err
	}
	digest := changeDigest("member.role", member, role)
	if _, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.member.role", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return member, tx.Commit()
	}
	var previous string
	err = tx.QueryRowContext(ctx, `SELECT m.role_key FROM memberships m JOIN identities i ON i.id=m.user_id AND i.audience=m.audience
 WHERE m.org_id=UNHEX(?) AND m.user_id=UNHEX(?) AND i.state='active' FOR UPDATE`, org, member).Scan(&previous)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if previous == "owner" || role == "owner" {
		if err = requireOwner(ctx, tx, actor, org); err != nil {
			return "", err
		}
	}
	if previous == "owner" && role != "owner" {
		ok, ownerErr := otherActiveOwnerExistsTx(ctx, tx, org, member)
		if ownerErr != nil {
			return "", ownerErr
		}
		if !ok {
			return "", ErrConflict
		}
	}
	if previous != role {
		if _, err = tx.ExecContext(ctx, `UPDATE memberships SET role_key=? WHERE org_id=UNHEX(?) AND user_id=UNHEX(?)`, role, org, member); err != nil {
			return "", err
		}
		if err = recordAudit(ctx, tx, org, actor, "tenancy.member.role", member, digest); err != nil {
			return "", err
		}
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.member.role", key, digest, rawID(member)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return member, nil
}

func (s *Service) RemoveMember(ctx context.Context, actor, org, key, member string) (string, error) {
	if !validID(member) || !validKey(key) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeManage(ctx, tx, actor, org); err != nil {
		return "", err
	}
	digest := changeDigest("member.remove", member)
	if result, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.member.remove", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return hex.EncodeToString(result), tx.Commit()
	}
	var role string
	err = tx.QueryRowContext(ctx, `SELECT role_key FROM memberships WHERE org_id=UNHEX(?) AND user_id=UNHEX(?) FOR UPDATE`, org, member).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if role == "owner" {
		if err = requireOwner(ctx, tx, actor, org); err != nil {
			return "", err
		}
		ok, ownerErr := otherActiveOwnerExistsTx(ctx, tx, org, member)
		if ownerErr != nil {
			return "", ownerErr
		}
		if !ok {
			return "", ErrConflict
		}
	}
	var orphaned int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM project_roles mine
 JOIN projects p ON p.id=mine.project_id AND p.org_id=mine.org_id
 JOIN identities mine_identity ON mine_identity.id=mine.user_id AND mine_identity.audience='customer' AND mine_identity.state='active'
 WHERE mine.org_id=UNHEX(?) AND mine.user_id=UNHEX(?) AND mine.role_key='owner'
 AND NOT EXISTS(SELECT 1 FROM project_roles other
  JOIN identities other_identity ON other_identity.id=other.user_id AND other_identity.audience='customer' AND other_identity.state='active'
  WHERE other.project_id=mine.project_id AND other.user_id<>mine.user_id AND other.role_key='owner')`, org, member).Scan(&orphaned)
	if err != nil {
		return "", err
	}
	if orphaned > 0 {
		return "", ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `DELETE pr FROM project_roles pr JOIN projects p ON p.id=pr.project_id AND p.org_id=pr.org_id
 WHERE pr.org_id=UNHEX(?) AND pr.user_id=UNHEX(?)`, org, member); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM memberships WHERE org_id=UNHEX(?) AND user_id=UNHEX(?)`, org, member); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, org, actor, "tenancy.member.remove", member, digest); err != nil {
		return "", err
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.member.remove", key, digest, rawID(member)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return member, nil
}

func (s *Service) CreateProject(ctx context.Context, actor, org, key, name string) (string, error) {
	if !validKey(key) || !validName(name) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeManage(ctx, tx, actor, org); err != nil {
		return "", err
	}
	digest := changeDigest("project.create", name)
	if result, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.project.create", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return hex.EncodeToString(result), tx.Commit()
	}
	var existing int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE org_id=UNHEX(?) AND name=? FOR UPDATE`, org, name).Scan(&existing)
	if err == nil {
		return "", ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	project := newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO projects(id,org_id,name) VALUES(UNHEX(?),UNHEX(?),?)`, project, org, name); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'owner')`, org, project, actor); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, org, actor, "tenancy.project.create", project, digest); err != nil {
		return "", err
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.project.create", key, digest, rawID(project)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return project, nil
}

func (s *Service) ProjectRolesPage(ctx context.Context, actor, org, project, after string, limit int) ([]ProjectRole, error) {
	if !validID(project) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := beginRead(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeRead(ctx, tx, actor, org); err != nil {
		return nil, err
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE id=UNHEX(?) AND org_id=UNHEX(?)`, project, org).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(pr.user_id)),CAST(i.email_key AS CHAR),
 SUBSTRING_INDEX(GROUP_CONCAT(pr.role_key ORDER BY FIELD(pr.role_key,'owner','admin','developer','reader')),',',1)
 FROM project_roles pr JOIN identities i ON i.id=pr.user_id AND i.audience='customer'
 WHERE pr.org_id=UNHEX(?) AND pr.project_id=UNHEX(?) AND (?='' OR pr.user_id>UNHEX(?))
 GROUP BY pr.user_id,i.email_key ORDER BY pr.user_id LIMIT ?`, org, project, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProjectRole, 0, limit+1)
	for rows.Next() {
		var item ProjectRole
		if err = rows.Scan(&item.ID, &item.Email, &item.RoleKey); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func otherProjectOwnerTx(ctx context.Context, tx *sql.Tx, org, project, member string) (bool, error) {
	var other int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM project_roles role
 JOIN identities identity ON identity.id=role.user_id AND identity.audience='customer' AND identity.state='active'
 WHERE role.org_id=UNHEX(?) AND role.project_id=UNHEX(?) AND role.user_id<>UNHEX(?) AND role.role_key='owner' LIMIT 1`, org, project, member).Scan(&other)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Service) SetProjectRole(ctx context.Context, actor, org, project, key, member, role string) (string, error) {
	if !validID(project) || !validID(member) || !validKey(key) || !validProjectRole(role) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeProjectManage(ctx, tx, actor, org, project); err != nil {
		return "", err
	}
	digest := changeDigest("project.role", project, member, role)
	if _, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.project.role", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return member, tx.Commit()
	}
	var memberExists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM memberships membership
 JOIN identities identity ON identity.id=membership.user_id AND identity.audience='customer' AND identity.state='active'
 WHERE membership.org_id=UNHEX(?) AND membership.user_id=UNHEX(?) FOR UPDATE`, org, member).Scan(&memberExists)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	var wasOwner bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM project_roles WHERE org_id=UNHEX(?) AND project_id=UNHEX(?)
 AND user_id=UNHEX(?) AND role_key='owner')`, org, project, member).Scan(&wasOwner)
	if err != nil {
		return "", err
	}
	if wasOwner && role != "owner" {
		other, otherErr := otherProjectOwnerTx(ctx, tx, org, project, member)
		if otherErr != nil {
			return "", otherErr
		}
		if !other {
			return "", ErrConflict
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM project_roles WHERE org_id=UNHEX(?) AND project_id=UNHEX(?) AND user_id=UNHEX(?)`, org, project, member); err != nil {
		return "", err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO project_roles(org_id,project_id,user_id,role_key) VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?)`, org, project, member, role); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, org, actor, "tenancy.project.role", project, digest); err != nil {
		return "", err
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.project.role", key, digest, rawID(member)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return member, nil
}

func (s *Service) RemoveProjectRole(ctx context.Context, actor, org, project, key, member string) (string, error) {
	if !validID(project) || !validID(member) || !validKey(key) {
		return "", ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeProjectManage(ctx, tx, actor, org, project); err != nil {
		return "", err
	}
	digest := changeDigest("project.role.remove", project, member)
	if result, replay, replayErr := replayTx(ctx, tx, actor, org, "tenancy.project.role.remove", key, digest); replayErr != nil {
		return "", replayErr
	} else if replay {
		return hex.EncodeToString(result), tx.Commit()
	}
	var wasOwner bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM project_roles WHERE org_id=UNHEX(?) AND project_id=UNHEX(?)
 AND user_id=UNHEX(?) AND role_key='owner') FOR UPDATE`, org, project, member).Scan(&wasOwner)
	if err != nil {
		return "", err
	}
	if wasOwner {
		other, otherErr := otherProjectOwnerTx(ctx, tx, org, project, member)
		if otherErr != nil {
			return "", otherErr
		}
		if !other {
			return "", ErrConflict
		}
	}
	result, deleteErr := tx.ExecContext(ctx, `DELETE FROM project_roles WHERE org_id=UNHEX(?) AND project_id=UNHEX(?) AND user_id=UNHEX(?)`, org, project, member)
	if deleteErr != nil {
		return "", deleteErr
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if deleted > 0 {
		if err = recordAudit(ctx, tx, org, actor, "tenancy.project.role.remove", project, digest); err != nil {
			return "", err
		}
	}
	if err = saveIdempotencyTx(ctx, tx, actor, org, "tenancy.project.role.remove", key, digest, rawID(member)); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return member, nil
}
