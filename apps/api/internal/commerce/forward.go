package commerce

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"math"
	"regexp"

	"edge.local/platform/contracts/policy"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

// ForwardRealmID is the shared account namespace of the local HTTP and SOCKS5 listeners.
const ForwardRealmID = "754ecc918d4b7d8bc34457f6c052478a"

const (
	forwardCreate = "forward.create"
	forwardRotate = "forward.rotate"
	forwardRevoke = "forward.revoke"
)

var loginName = regexp.MustCompile(`^[a-z][a-z0-9_]{3,31}$`)

// ForwardIssued is returned only to the first successful caller. The plaintext
// password is never part of an audit entry or an idempotency result.
type ForwardIssued struct {
	ID        string `json:"id"`
	Value     string `json:"value"`
	ExpiresAt string `json:"expires_at"`
}

func (s *Service) CreateForwardLogin(ctx context.Context, actor, project, key, entitlement, username string) (ForwardIssued, error) {
	if !loginName.MatchString(username) {
		return ForwardIssued{}, ErrInvalid
	}
	return s.changeForward(ctx, actor, project, key, forwardCreate, entitlement, username)
}

func (s *Service) RotateForwardLogin(ctx context.Context, actor, project, key, id string) (ForwardIssued, error) {
	return s.changeForward(ctx, actor, project, key, forwardRotate, id, "")
}

func (s *Service) RevokeForwardLogin(ctx context.Context, actor, project, key, id string) error {
	_, err := s.changeForward(ctx, actor, project, key, forwardRevoke, id, "")
	return err
}

// Lock the project on writes, including when there is no principal yet. This
// serializes competing owners, while each project's actual parent determines
// authorization. Billing and project-only roles cannot access credentials.
func (s *Service) forwardProject(ctx context.Context, actor, project string, write bool) (*sql.Tx, string, error) {
	if !validID(actor) || !validID(project) {
		return nil, "", ErrInvalid
	}
	var opts *sql.TxOptions
	query := `SELECT LOWER(HEX(p.org_id)),m.role_key FROM projects p
 JOIN memberships m ON m.org_id=p.org_id AND m.audience='customer'
 JOIN identities i ON i.id=m.user_id AND i.audience=m.audience AND i.state='active'
 WHERE p.id=UNHEX(?) AND m.user_id=UNHEX(?)`
	if write {
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
		query += " FOR UPDATE"
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, "", err
	}
	var org, role string
	err = tx.QueryRowContext(ctx, query, project, actor).Scan(&org, &role)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err == nil && role != "owner" && role != "admin" {
		err = ErrDenied
	}
	if err != nil {
		tx.Rollback()
		return nil, "", err
	}
	return tx, org, nil
}

func (s *Service) changeForward(ctx context.Context, actor, project, key, action, target, username string) (ForwardIssued, error) {
	if !validKey(key) || !validID(target) {
		return ForwardIssued{}, ErrInvalid
	}
	var secret [24]byte
	rand.Read(secret[:])
	value := base64.RawURLEncoding.EncodeToString(secret[:])
	var hash []byte
	if action == forwardCreate || action == forwardRotate {
		var hashErr error
		hash, hashErr = bcrypt.GenerateFromPassword([]byte(value), bcrypt.DefaultCost)
		if hashErr != nil {
			return ForwardIssued{}, hashErr
		}
	}
	tx, org, err := s.forwardProject(ctx, actor, project, true)
	if err != nil {
		return ForwardIssued{}, err
	}
	defer tx.Rollback()

	digest := sha256.Sum256([]byte(action + "/" + target + "/" + username))
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`, actor, project, action, key).Scan(&prior)
	if err == nil {
		if action == forwardRevoke && bytes.Equal(prior, digest[:]) {
			return ForwardIssued{ID: target}, nil
		}
		return ForwardIssued{}, ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ForwardIssued{}, err
	}

	out, err := applyForward(ctx, tx, project, action, target, username, value, hash)
	if err != nil {
		var sqlErr *mysql.MySQLError
		if errors.As(err, &sqlErr) && sqlErr.Number == 1062 {
			return ForwardIssued{}, ErrConflict
		}
		return ForwardIssued{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, newID(), actor, project, action, key, digest[:], out.ID)
	if err != nil {
		return ForwardIssued{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), org, actor, action, out.ID, auditRequestID(ctx), digest[:])
	if err != nil {
		return ForwardIssued{}, err
	}
	if err = forwardWrite(ctx, tx, "UPDATE forward_control SET revision=revision+1 WHERE id=1"); err != nil {
		return ForwardIssued{}, err
	}
	if action == forwardCreate {
		// The revision row serializes capacity checks across projects, so a
		// committed account can always fit in a worker snapshot.
		var count int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*)
 FROM proxy_principals p JOIN credential_versions v ON v.principal_id=p.id
 WHERE p.realm_id=UNHEX(?) AND p.kind='forward'
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)`, ForwardRealmID).Scan(&count)
		if err != nil {
			return ForwardIssued{}, err
		}
		if count > policy.MaxForwardAccounts {
			return ForwardIssued{}, ErrConflict
		}
	}
	if err = tx.Commit(); err != nil {
		return ForwardIssued{}, err
	}
	return out, nil
}

func forwardWrite(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

func applyForward(ctx context.Context, tx *sql.Tx, project, action, target, username, value string, hash []byte) (ForwardIssued, error) {
	var out ForwardIssued
	var entitlement string
	var generation uint64
	if action == forwardCreate {
		entitlement = target
		out.ID = newID()
	} else {
		out.ID = target
		err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(p.entitlement_id)),v.generation
 FROM proxy_principals p JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 WHERE p.id=UNHEX(?) AND p.project_id=UNHEX(?) AND p.kind='forward' AND p.realm_id=UNHEX(?)
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6) FOR UPDATE`, out.ID, project, ForwardRealmID).Scan(&entitlement, &generation)
		if errors.Is(err, sql.ErrNoRows) {
			return ForwardIssued{}, ErrNotFound
		}
		if err != nil {
			return ForwardIssued{}, err
		}
	}
	err := tx.QueryRowContext(ctx, `SELECT DATE_FORMAT(c.valid_until,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND e.project_id=UNHEX(?) AND e.kind='forward' AND e.state='active'
 AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6) FOR UPDATE`, entitlement, project).Scan(&out.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ForwardIssued{}, ErrNotFound
	}
	if err != nil {
		return ForwardIssued{}, err
	}
	if action == forwardCreate {
		if err = createPrincipal(ctx, tx, out.ID, project, entitlement, username); err != nil {
			return ForwardIssued{}, err
		}
	} else {
		if err = forwardWrite(ctx, tx, `UPDATE credential_versions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE credential_id=UNHEX(?) AND generation=? AND revoked_at IS NULL`, out.ID, generation); err != nil {
			return ForwardIssued{}, err
		}
		if err = forwardWrite(ctx, tx, `INSERT INTO access_revocations(id,credential_id,through_generation,force_close,deadline,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,TRUE,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE,UTC_TIMESTAMP(6))`, newID(), out.ID, generation); err != nil {
			return ForwardIssued{}, err
		}
		if action == forwardRevoke {
			return out, nil
		}
	}

	if generation == math.MaxUint64 {
		return ForwardIssued{}, ErrConflict
	}
	out.Value = value
	// Recheck the database clock after password hashing. Both entitlement
	// and contract remain locked until the control revision commits.
	err = forwardWrite(ctx, tx, `INSERT INTO credential_versions(credential_id,generation,principal_id,material_ref,valid_until)
 SELECT UNHEX(?),?,UNHEX(?),?,c.valid_until
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND c.valid_until>UTC_TIMESTAMP(6)`, out.ID, generation+1, out.ID, hash, entitlement)
	if err != nil {
		return ForwardIssued{}, err
	}
	return out, nil
}

func createPrincipal(ctx context.Context, tx *sql.Tx, id, project, entitlement, username string) error {
	var occupied bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_principals p
 JOIN credential_versions v ON v.principal_id=p.id WHERE p.project_id=UNHEX(?) AND p.entitlement_id=UNHEX(?)
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6))`, project, entitlement).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return ErrConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT IGNORE INTO proxy_realms(id,name,allowed_protocols,revision)
 VALUES(UNHEX(?),'edge-local-forward','["http","socks5"]',1)`, ForwardRealmID)
	if err != nil {
		return err
	}
	// A revoked username remains reserved. A new account gets a new identity.
	return forwardWrite(ctx, tx, `INSERT INTO proxy_principals(id,project_id,entitlement_id,kind,realm_id,login_key,policy,follows_contract)
 SELECT UNHEX(?),UNHEX(?),UNHEX(?),'forward',id,?,'{}',TRUE FROM proxy_realms
 WHERE id=UNHEX(?) AND name='edge-local-forward'`, id, project, entitlement, username, ForwardRealmID)
}
