// Package machinestream owns authenticated machine control sessions and durable
// dispatch for control-link probes and local worker releases.
package machinestream

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"math"
	"slices"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"
	"edge.local/platform/apps/api/internal/routing"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Service struct {
	db               *sql.DB
	owner            []byte
	endpoints        func() []string
	heartbeat, lease time.Duration
	secret           []byte
	routing          *routing.Service
}

func New(db *sql.DB, owner []byte, endpoints []string, heartbeat, lease time.Duration) *Service {
	return NewWithSecret(db, owner, endpoints, heartbeat, lease, nil)
}

// NewWithSecret additionally enables subscription sing-box release compilation.
// Existing forward-proxy and CDN callers continue to use New without a secret.
func NewWithSecret(db *sql.DB, owner []byte, endpoints []string, heartbeat, lease time.Duration, secret []byte) *Service {
	fixed := slices.Clone(endpoints)
	return NewWithEndpointSource(db, owner, func() []string { return fixed }, heartbeat, lease, secret)
}

// NewWithEndpointSource reads the current endpoint set during each handshake.
func NewWithEndpointSource(db *sql.DB, owner []byte, endpoints func() []string, heartbeat, lease time.Duration, secret []byte) *Service {
	service := &Service{db: db, owner: bytes.Clone(owner), endpoints: endpoints,
		heartbeat: heartbeat, lease: lease, secret: bytes.Clone(secret)}
	if router, err := routing.New(db, secret); err == nil {
		service.routing = router
	}
	return service
}

type session struct {
	machine, cert, org []byte
	authEpoch          uint64
	wire               *pb.Session
	until              time.Time
	inFlight           []byte
	recovering         bool
	forwardProxy       bool
	singbox            bool
	singbox114         bool
	singboxWithheldRev uint64
	proxyRevision      uint64
	proxyPending       *pb.Instruction
	cdn                bool
	routing            bool
	cdnPending         *pb.Instruction
	cdnRevision        uint64
	routingPending     *pb.Instruction
	routingRevision    uint64
}

var (
	errIdentity = status.Error(codes.Unauthenticated, "machine credentials rejected")
	errStale    = status.Error(codes.Aborted, "control session superseded")
	errExpired  = status.Error(codes.DeadlineExceeded, "control lease expired")
)

func (s *Service) transaction(ctx context.Context) (*sql.Tx, error) {
	return s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

// All operations lock the machine first. A competing API can only supersede
// this session before or after a whole operation, never partway through it.
func (s *Service) acquire(ctx context.Context, machineID, certDigest []byte) (*session, error) {
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	c := &session{machine: bytes.Clone(machineID), cert: bytes.Clone(certDigest), wire: &pb.Session{SessionId: make([]byte, 16)}}
	rand.Read(c.wire.SessionId)
	var state string
	err = tx.QueryRowContext(ctx, `SELECT org_id,lifecycle,session_epoch,auth_epoch FROM machines
 WHERE id=? FOR UPDATE`, c.machine).Scan(&c.org, &state, &c.wire.Epoch, &c.authEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errIdentity
	}
	if err != nil {
		return nil, err
	}
	switch state {
	case "online", "draining":
	case "enrolled", "unknown":
		if !lifecycle.Allowed("machines", state, "online") {
			return nil, errIdentity
		}
	default:
		return nil, errIdentity
	}
	if c.wire.Epoch == math.MaxUint64 {
		return nil, status.Error(codes.FailedPrecondition, "session epoch exhausted")
	}
	var valid int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM machine_credentials WHERE machine_id=? AND cert_digest=?
 AND auth_epoch=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) LOCK IN SHARE MODE`, c.machine, c.cert, c.authEpoch).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errIdentity
	}
	if err != nil {
		return nil, err
	}
	c.wire.Epoch++
	if _, err := tx.ExecContext(ctx, "UPDATE machines SET lifecycle=IF(lifecycle='draining','draining','online'),session_epoch=? WHERE id=?", c.wire.Epoch, c.machine); err != nil {
		return nil, err
	}
	// A new control lease cannot attest to the previous routing probe.
	// Keep its diagnostics until the agent's first post-Welcome sample.
	if _, err := tx.ExecContext(ctx, `UPDATE machine_worker_health SET reachable=0,ready=0,
 reason_code=IF(reason_code='','awaiting_probe',reason_code) WHERE machine_id=? AND module=2`, c.machine); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM machine_sessions WHERE machine_id=?", c.machine); err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,?,?,?,cert_digest,LEAST(expires_at,UTC_TIMESTAMP(6)+INTERVAL ? MICROSECOND)
 FROM machine_credentials WHERE machine_id=? AND cert_digest=?`, c.wire.SessionId, c.wire.Epoch, s.owner, s.lease.Microseconds(), c.machine, c.cert)
	if err != nil {
		return nil, err
	}
	if err := s.check(ctx, tx, c); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return c, nil
}

const leaseQuery = `SELECT TIMESTAMPDIFF(MICROSECOND,UTC_TIMESTAMP(6),LEAST(s.lease_until,k.expires_at))`
const currentOwner = ` FROM machine_sessions s JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=s.machine_id
 JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.auth_epoch=k.auth_epoch
 WHERE s.machine_id=? AND s.session_id=? AND s.epoch=? AND s.owner_api=? AND s.cert_digest=?
 AND k.revoked_at IS NULL AND k.auth_epoch=? AND m.lifecycle IN ('online','draining') AND m.org_id=?`

func (s *Service) scope(c *session) []any {
	return []any{c.machine, c.wire.SessionId, c.wire.Epoch, s.owner, c.cert, c.authEpoch, c.org}
}

// check requires a transaction holding the machine row. Use database time
// for authorization and local monotonic time to bound transport waits.
func (s *Service) check(ctx context.Context, tx *sql.Tx, c *session) error {
	now := time.Now()
	var micros int64
	err := tx.QueryRowContext(ctx, leaseQuery+currentOwner+" FOR UPDATE", s.scope(c)...).Scan(&micros)
	if errors.Is(err, sql.ErrNoRows) {
		return errStale
	}
	if err != nil {
		return err
	}
	if micros <= 0 {
		return errExpired
	}
	c.until = now.Add(time.Duration(min(micros, s.lease.Microseconds())) * time.Microsecond)
	if !time.Now().Before(c.until) {
		return errExpired
	}
	return nil
}

func (s *Service) active(ctx context.Context, c *session, renew bool, work func(*sql.Tx) error) error {
	tx, err := s.transaction(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var ok int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM machines WHERE id=? AND session_epoch=? FOR UPDATE", c.machine, c.wire.Epoch).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return errStale
	}
	if err != nil {
		return err
	}
	if err := s.withLockedSession(ctx, tx, c, renew, work); err != nil {
		return err
	}
	return tx.Commit()
}

// withLockedSession checks the lease before and after work. The caller must
// hold the machine row lock and commit only on success.
func (s *Service) withLockedSession(ctx context.Context, tx *sql.Tx, c *session, renew bool, work func(*sql.Tx) error) error {
	if err := s.check(ctx, tx, c); err != nil {
		return err
	}
	if renew {
		// Do not allow a late heartbeat to revive an expired session.
		_, err := tx.ExecContext(ctx, `UPDATE machine_sessions s JOIN machine_credentials k
 ON k.cert_digest=s.cert_digest AND k.machine_id=s.machine_id
 SET s.lease_until=LEAST(k.expires_at,UTC_TIMESTAMP(6)+INTERVAL ? MICROSECOND)
 WHERE s.machine_id=? AND s.lease_until>UTC_TIMESTAMP(6) AND k.expires_at>UTC_TIMESTAMP(6)`, s.lease.Microseconds(), c.machine)
		if err != nil {
			return err
		}
	}
	if work != nil {
		if err := work(tx); err != nil {
			return err
		}
	}
	// Work may have waited for another transaction. Recheck the clock
	// before committing any side effect or acknowledging it on the wire.
	return s.check(ctx, tx, c)
}

// Cleanup survives cancellation of the RPC. The exact session and owner
// predicate stops a stale stream's defer from taking its replacement offline.
func (s *Service) release(c *session) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tx, err := s.transaction(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback()
	var state string
	if err := tx.QueryRowContext(ctx, "SELECT lifecycle FROM machines WHERE id=? AND session_epoch=? FOR UPDATE", c.machine, c.wire.Epoch).Scan(&state); err != nil {
		return
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM machine_sessions WHERE machine_id=? AND session_id=? AND owner_api=? AND epoch=? AND cert_digest=?`, c.machine, c.wire.SessionId, s.owner, c.wire.Epoch, c.cert)
	if err != nil {
		return
	}
	n, err := res.RowsAffected()
	if err != nil || n != 1 {
		return
	}
	if state == "online" && lifecycle.Allowed("machines", state, "unknown") {
		if _, err := tx.ExecContext(ctx, "UPDATE machines SET lifecycle='unknown' WHERE id=? AND session_epoch=? AND lifecycle='online'", c.machine, c.wire.Epoch); err != nil {
			return
		}
	}
	_ = tx.Commit()
}
