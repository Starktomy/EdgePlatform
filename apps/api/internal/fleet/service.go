// Package fleet provides operator-only machine inventory and control diagnostics.
package fleet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/authorization"
	"edge.local/platform/apps/api/internal/lifecycle"
	"github.com/go-sql-driver/mysql"
)

var (
	ErrPrecondition = errors.New("machine metadata revision mismatch")
	ErrDenied       = errors.New("machine operator required")
	ErrInvalid      = errors.New("invalid machine request")
	ErrConflict     = errors.New("machine state or request conflict")
	ErrNotFound     = errors.New("machine or probe not found")
)

// A separate, fixed operator scope for platform machines. Never accept a
// customer organization or an arbitrary pool as the machine owner.
const (
	scope = "00000000000000000000000000000001"
	pool  = "00000000000000000000000000000002"
)

type Service struct{ db *sql.DB }

func New(db *sql.DB) *Service { return &Service{db: db} }

// EnsureDefaultPool provisions the operator pool referenced by machine
// creation. Repeated migrations leave existing names and policies intact.
func (s *Service) EnsureDefaultPool(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO machine_pools(id,name,region,allowed_modules,constraints_json)
 VALUES(UNHEX(?),'default','unassigned','[]','{}') ON DUPLICATE KEY UPDATE id=id`, pool)
	if err != nil {
		return err
	}
	var exists int
	return s.db.QueryRowContext(ctx, "SELECT 1 FROM machine_pools WHERE id=UNHEX(?)", pool).Scan(&exists)
}

func (s *Service) SeedDevelopmentPool(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO machine_pools(id,name,region,allowed_modules,constraints_json)
 VALUES(UNHEX(?),'local','local','[]','{}') ON DUPLICATE KEY UPDATE id=id`, pool)
	return err
}

type Action string

const (
	Configure Action = "machine.configure"
	Edit      Action = "machine.update"
	Create    Action = "machine.create"
	Issue     Action = "machine.issue"
	Drain     Action = "machine.drain"
	Undrain   Action = "machine.undrain"
	Revoke    Action = "machine.revoke"
	Probe     Action = "machine.probe"
)

type Command struct {
	Action                    Action
	Policy                    *Budget `json:",omitempty"`
	Confirmation              string  `json:",omitempty"`
	Revision                  uint64  `json:",omitempty"`
	MachineID                 string
	Name, FaultDomain, PoolID string
	ExpiresAt                 time.Time
	Reason                    string
	ForwardProxy              bool   `json:",omitempty"`
	HTTPPort                  uint16 `json:",omitempty"`
	SOCKS5Port                uint16 `json:",omitempty"`
}

type Result struct {
	State string
	ID    string
	Token string
}

func id() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func validID(v string) bool {
	if len(v) != 32 || strings.ToLower(v) != v {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}
func validText(v string, max int) bool {
	return v != "" && strings.TrimSpace(v) == v && utf8.RuneCountInString(v) <= max && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (s *Service) Execute(ctx context.Context, actor, key, requestID string, cmd Command) (Result, error) {
	if !validID(actor) || !validID(requestID) || key == "" || len(key) > 96 || cmd.Action != Create && !validID(cmd.MachineID) {
		return Result{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback()
	// Serialize command keys for this operator; check the grant again in the write transaction.
	err = authorization.Machine.Check(ctx, tx, actor, true)
	if errors.Is(err, sql.ErrNoRows) {
		return Result{}, ErrDenied
	}
	if err != nil {
		return Result{}, err
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return Result{}, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	var stored []byte
	var res Result
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key=? AND client_key=? FOR UPDATE`, actor, scope, cmd.Action, key).Scan(&stored, &res.ID)
	if err == nil {
		// Never persist or return an enrollment token a second time. A new
		// issuance explicitly invalidates the outstanding token for this machine.
		if cmd.Action == Issue || !bytes.Equal(stored, digest[:]) {
			return Result{}, ErrConflict
		}
		if cmd.Action == Undrain {
			var storedState bool
			res.ID, res.State, storedState = strings.Cut(res.ID, ":")
			if !storedState {
				res.State = "online"
			} // Pre-upgrade receipts could only succeed online.
		}
		return res, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Result{}, err
	}
	res, err = cmd.apply(ctx, tx, actor, key, digest[:])
	if err != nil {
		var dbErr *mysql.MySQLError
		if errors.As(err, &dbErr) && dbErr.Number == 1062 {
			return Result{}, ErrConflict
		}
		return Result{}, err
	}
	ref := res.ID
	if cmd.Action == Undrain {
		ref += ":" + res.State
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, id(), actor, scope, cmd.Action, key, digest[:], ref)
	if err != nil {
		return Result{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`, id(), scope, actor, cmd.Action, res.ID, requestID, digest[:])
	if err != nil {
		return Result{}, err
	}
	if err = tx.Commit(); err != nil {
		return Result{}, err
	}
	return res, nil
}

func (c Command) apply(ctx context.Context, tx *sql.Tx, actor, key string, digest []byte) (Result, error) {
	if c.Action == Create {
		if !validText(c.Name, 96) || !validText(c.FaultDomain, 96) || c.PoolID != "" && c.PoolID != pool {
			return Result{}, ErrInvalid
		}
		if c.HTTPPort != 0 || c.SOCKS5Port != 0 {
			if !c.ForwardProxy || c.HTTPPort < 1024 || c.SOCKS5Port < 1024 || c.HTTPPort == c.SOCKS5Port {
				return Result{}, ErrInvalid
			}
		}
		machine := id()
		capabilities := "[]"
		if c.ForwardProxy {
			capabilities = `["forward_proxy"]`
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(UNHEX(?),UNHEX(?),?,?,'created',1,?)`, machine, scope, c.Name, c.FaultDomain, capabilities)
		if err != nil {
			return Result{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO pool_members(id,machine_id,pool_id,drain,weight)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),0,1)`, id(), machine, pool)
		if err != nil {
			return Result{}, err
		}
		if c.ForwardProxy {
			// An empty production database has no forward assignment. Only
			// initialize the singleton on first use, retaining any configured
			// ports when an operator replaces the old node without overrides.
			_, err = tx.ExecContext(ctx, `INSERT INTO forward_control(id,http_port,socks_port)
 VALUES(1,18080,18081) ON DUPLICATE KEY UPDATE id=id`)
			if err != nil {
				return Result{}, err
			}
			res, err := tx.ExecContext(ctx, `UPDATE forward_control
 SET machine_id=UNHEX(?),revision=revision+1,active_revision=0,ready_until=NULL,
 http_port=COALESCE(NULLIF(?,0),http_port),socks_port=COALESCE(NULLIF(?,0),socks_port)
 WHERE id=1 AND machine_id IS NULL`, machine, c.HTTPPort, c.SOCKS5Port)
			if err != nil {
				return Result{}, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return Result{}, err
			}
			if n != 1 {
				return Result{}, ErrConflict
			}
		}
		return Result{ID: machine}, nil
	}
	var state string
	err := tx.QueryRowContext(ctx, "SELECT lifecycle FROM machines WHERE org_id=UNHEX(?) AND id=UNHEX(?) FOR UPDATE", scope, c.MachineID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return Result{}, ErrNotFound
	}
	if err != nil {
		return Result{}, err
	}
	switch c.Action {
	case Configure:
		return c.configure(ctx, tx, state)
	case Edit:
		if !validText(c.Name, 96) || !validText(c.FaultDomain, 96) || c.Revision == 0 {
			return Result{}, ErrInvalid
		}
		if state == "revoked" {
			return Result{}, ErrConflict
		}
		var revision uint64
		var domain string
		if err := tx.QueryRowContext(ctx, "SELECT metadata_revision,fault_domain FROM machines WHERE id=UNHEX(?)", c.MachineID).Scan(&revision, &domain); err != nil {
			return Result{}, err
		}
		if c.Revision != revision {
			return Result{}, ErrPrecondition
		}
		// GeoDNS uses fault domains as region keys. Do not silently move deployed replicas.
		if domain != c.FaultDomain {
			var placed bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM cdn_placements WHERE machine_id=UNHEX(?))", c.MachineID).Scan(&placed); err != nil {
				return Result{}, err
			}
			if placed {
				return Result{}, ErrConflict
			}
		}
		_, err = tx.ExecContext(ctx, "UPDATE machines SET name=?,fault_domain=?,metadata_revision=metadata_revision+1 WHERE id=UNHEX(?)", c.Name, c.FaultDomain, c.MachineID)
		return Result{ID: c.MachineID}, err
	case Issue:
		if state != "created" {
			return Result{}, ErrConflict
		}
		ttl := time.Until(c.ExpiresAt)
		if ttl <= 0 || ttl > 30*time.Minute {
			return Result{}, ErrInvalid
		}
		_, err = tx.ExecContext(ctx, `UPDATE enrollments SET expires_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?) AND consumed_at IS NULL AND expires_at>UTC_TIMESTAMP(6)`, c.MachineID)
		if err != nil {
			return Result{}, err
		}
		token := make([]byte, 32)
		rand.Read(token)
		h := sha256.Sum256(token)
		_, err = tx.ExecContext(ctx, `INSERT INTO enrollments(token_digest,machine_id,expires_at) VALUES(?,UNHEX(?),?)`, h[:], c.MachineID, c.ExpiresAt.UTC())
		return Result{ID: c.MachineID, Token: base64.RawURLEncoding.EncodeToString(token)}, err
	case Drain:
		if !lifecycle.Allowed("machines", state, "draining") {
			return Result{}, ErrConflict
		}
		impact, err := previewImpact(ctx, tx, c.MachineID)
		if err != nil {
			return Result{}, err
		}
		if impact.Confirmation != c.Confirmation {
			return Result{}, ErrPrecondition
		}
		if _, err = tx.ExecContext(ctx, "UPDATE machines SET lifecycle='draining' WHERE id=UNHEX(?)", c.MachineID); err != nil {
			return Result{}, err
		}
		return Result{ID: c.MachineID}, nil
	case Undrain:
		if state != "draining" {
			return Result{}, ErrConflict
		}
		var hasSession int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM machine_sessions s JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch
 WHERE s.machine_id=UNHEX(?) AND s.lease_until>UTC_TIMESTAMP(6) LIMIT 1`, c.MachineID).Scan(&hasSession)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Result{}, err
		}
		nextState := "unknown"
		if hasSession == 1 {
			nextState = "online"
		}
		if !lifecycle.Allowed("machines", state, nextState) {
			return Result{}, ErrConflict
		}
		if _, err = tx.ExecContext(ctx, "UPDATE machines SET lifecycle=? WHERE id=UNHEX(?)", nextState, c.MachineID); err != nil {
			return Result{}, err
		}
		return Result{ID: c.MachineID, State: nextState}, nil
	case Revoke:
		if !validText(c.Reason, 256) {
			return Result{}, ErrInvalid
		}
		if !lifecycle.Allowed("machines", state, "revoked") {
			return Result{}, ErrConflict
		}
		for _, q := range []string{
			"UPDATE machines SET lifecycle='revoked',auth_epoch=auth_epoch+1 WHERE id=UNHEX(?)",
			"UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?) AND revoked_at IS NULL",
			"UPDATE enrollments SET expires_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?) AND expires_at>UTC_TIMESTAMP(6)",
			"DELETE FROM machine_sessions WHERE machine_id=UNHEX(?)",
			"UPDATE forward_control SET machine_id=NULL,revision=revision+1,active_revision=0,ready_until=NULL WHERE machine_id=UNHEX(?)",
			"UPDATE forward_releases SET sealed_artifact=NULL WHERE machine_id=UNHEX(?) AND sealed_artifact IS NOT NULL",
			"UPDATE singbox_controls SET ready_until=NULL,updated_at=UTC_TIMESTAMP(6) WHERE machine_id=UNHEX(?)",
			"UPDATE proxy_endpoint_targets SET ready_until=NULL WHERE assignment_id=UNHEX(?)",
			"DELETE FROM connection_leases WHERE assignment_id=UNHEX(?)",
			"UPDATE singbox_releases SET sealed_artifact=NULL WHERE machine_id=UNHEX(?) AND sealed_artifact IS NOT NULL",
			"UPDATE routing_releases SET sealed_artifact=NULL WHERE machine_id=UNHEX(?) AND sealed_artifact IS NOT NULL",
			"UPDATE cdn_releases SET cdn_manifest=NULL,renew_at=NULL WHERE machine_id=UNHEX(?) AND cdn_manifest IS NOT NULL",
			"UPDATE jobs j JOIN machine_probes p ON p.job_id=j.id SET j.state=IF(j.state='queued','cancelled','failed') WHERE p.machine_id=UNHEX(?) AND j.state IN ('queued','running')",
		} {
			if _, err = tx.ExecContext(ctx, q, c.MachineID); err != nil {
				return Result{}, err
			}
		}
		return Result{ID: c.MachineID}, nil
	case Probe:
		if state != "online" && state != "enrolled" && state != "unknown" {
			return Result{}, ErrConflict
		}
		job := id()
		nonce := make([]byte, 32)
		rand.Read(nonce)
		clientKey := sha256.Sum256([]byte("link-probe/" + actor + "/" + key))
		_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,org_id,client_key,request_digest,state,deadline)
 VALUES(UNHEX(?),UNHEX(?),?,?,'queued',UTC_TIMESTAMP(6)+INTERVAL 2 MINUTE)`, job, scope, clientKey[:], digest)
		if err != nil {
			return Result{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO machine_probes(job_id,machine_id,nonce,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`, job, c.MachineID, nonce)
		return Result{ID: job}, err
	default:
		return Result{}, ErrInvalid
	}
}
