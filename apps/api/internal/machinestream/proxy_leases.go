package machinestream

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const proxyConnectionLeaseTTL = 90 * time.Second

func validLeaseSession(in *pb.Session) bool {
	return in != nil && len(in.SessionId) == 16 && in.Epoch > 0
}

// lockLeaseSession fences an admission request to the exact mTLS control
// session that the EdgeNode used to obtain it. The machine row lock also
// serializes a reconnect with an admission transaction.
func (s *Service) lockLeaseSession(ctx context.Context, tx *sql.Tx, machine, cert []byte, wire *pb.Session) error {
	if len(machine) != 16 || len(cert) != 32 || !validLeaseSession(wire) {
		return errStale
	}
	var valid int
	err := tx.QueryRowContext(ctx, `SELECT 1
 FROM machines m
 JOIN machine_credentials k ON k.machine_id=m.id AND k.cert_digest=?
 JOIN machine_sessions ss ON ss.machine_id=m.id AND ss.session_id=? AND ss.epoch=?
  AND ss.owner_api=? AND ss.cert_digest=k.cert_digest
 WHERE m.id=? AND m.session_epoch=ss.epoch AND m.auth_epoch=k.auth_epoch
  AND m.lifecycle='online' AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
  AND ss.lease_until>UTC_TIMESTAMP(6)
 FOR UPDATE`, cert, wire.SessionId, wire.Epoch, s.owner, machine).Scan(&valid)
	if errors.Is(err, sql.ErrNoRows) {
		return errStale
	}
	return err
}

func (s *Service) proxyLeasePolicy(ctx context.Context, tx *sql.Tx, principal, assignment, machine []byte) (uint32, uint32, time.Time, error) {
	if len(principal) != 16 || len(assignment) != 16 || len(machine) != 16 || !bytes.Equal(assignment, machine) {
		return 0, 0, time.Time{}, status.Error(codes.InvalidArgument, "invalid proxy lease identity")
	}
	var principalExists int
	if err := tx.QueryRowContext(ctx, "SELECT 1 FROM proxy_principals WHERE id=? FOR UPDATE", principal).Scan(&principalExists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, time.Time{}, status.Error(codes.Unauthenticated, "proxy principal is no longer active")
		}
		return 0, 0, time.Time{}, err
	}
	var maxSessions, maxDevices uint32
	var validUntil time.Time
	if err := tx.QueryRowContext(ctx, `SELECT pp.max_sessions,pp.max_devices,v.valid_until
 FROM proxy_principals p
 JOIN proxy_policies pp ON pp.principal_id=p.id
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN assignments a ON a.id=? AND a.machine_id=? AND a.module=4 AND a.resource_id=? AND a.retired_at IS NULL
 WHERE p.id=? AND p.kind='forward' AND e.state='active' AND c.state='active'
  AND c.valid_until>UTC_TIMESTAMP(6) AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
	 ORDER BY pp.revision DESC,v.generation DESC LIMIT 1`, assignment, machine, machine, principal).
		Scan(&maxSessions, &maxDevices, &validUntil); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, time.Time{}, status.Error(codes.Unauthenticated, "proxy credential is no longer active")
		}
		return 0, 0, time.Time{}, err
	}
	return maxSessions, maxDevices, validUntil, nil
}

func (s *Service) AcquireConnectionLease(ctx context.Context, machine, cert []byte, request *pb.ConnectionLeaseRequest) (*pb.ConnectionLease, error) {
	if request == nil || len(request.PrincipalId) != 16 || len(request.AssignmentId) != 16 || len(request.SourceDigest) != 32 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy lease request")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.lockLeaseSession(ctx, tx, machine, cert, request.Session); err != nil {
		return nil, err
	}
	maxSessions, maxDevices, validUntil, err := s.proxyLeasePolicy(ctx, tx, request.PrincipalId, request.AssignmentId, machine)
	if err != nil {
		return nil, err
	}
	// Expired rows are harmless, but deleting them here keeps the admission
	// counts bounded after a worker or host disappears without a release.
	if _, err = tx.ExecContext(ctx, `DELETE FROM connection_leases
 WHERE principal_id=? AND expires_at<=UTC_TIMESTAMP(6)`, request.PrincipalId); err != nil {
		return nil, err
	}
	var active uint64
	var devices uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(slots),0),COUNT(DISTINCT source_digest)
 FROM connection_leases WHERE principal_id=? AND expires_at>UTC_TIMESTAMP(6)`, request.PrincipalId).Scan(&active, &devices); err != nil {
		return nil, err
	}
	if maxSessions > 0 && active >= uint64(maxSessions) {
		return nil, status.Error(codes.ResourceExhausted, "proxy connection limit reached")
	}
	var knownSource bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connection_leases
 WHERE principal_id=? AND source_digest=? AND expires_at>UTC_TIMESTAMP(6))`, request.PrincipalId, request.SourceDigest).Scan(&knownSource); err != nil {
		return nil, err
	}
	if maxDevices > 0 && !knownSource && devices >= uint64(maxDevices) {
		return nil, status.Error(codes.ResourceExhausted, "proxy device limit reached")
	}
	leaseID := make([]byte, 16)
	if _, err = rand.Read(leaseID); err != nil {
		return nil, err
	}
	expires := time.Now().UTC().Add(proxyConnectionLeaseTTL)
	if validUntil.Before(expires) {
		expires = validUntil
	}
	if !expires.After(time.Now()) {
		return nil, status.Error(codes.Unauthenticated, "proxy credential expired")
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO connection_leases
 (id,principal_id,assignment_id,source_digest,slots,expires_at) VALUES(?,?,?,?,1,?)`, leaseID, request.PrincipalId, request.AssignmentId, request.SourceDigest, expires); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &pb.ConnectionLease{LeaseId: leaseID, ExpiresAtUnixMs: expires.UnixMilli()}, nil
}

func (s *Service) RenewConnectionLease(ctx context.Context, machine, cert []byte, request *pb.ConnectionLeaseRenewal) (*pb.ConnectionLease, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy lease renewal")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.lockLeaseSession(ctx, tx, machine, cert, request.Session); err != nil {
		return nil, err
	}
	var validUntil time.Time
	if err = tx.QueryRowContext(ctx, `SELECT v.valid_until
 FROM connection_leases l JOIN proxy_principals p ON p.id=l.principal_id
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 WHERE l.id=? AND l.assignment_id=? AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)`, request.LeaseId, machine).Scan(&validUntil); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Error(codes.NotFound, "proxy lease not found")
		}
		return nil, err
	}
	expires := time.Now().UTC().Add(proxyConnectionLeaseTTL)
	if validUntil.Before(expires) {
		expires = validUntil
	}
	result, err := tx.ExecContext(ctx, `UPDATE connection_leases SET expires_at=?
 WHERE id=? AND assignment_id=? AND expires_at>UTC_TIMESTAMP(6)`, expires, request.LeaseId, machine)
	if err != nil {
		return nil, err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return nil, status.Error(codes.NotFound, "proxy lease expired")
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return &pb.ConnectionLease{LeaseId: append([]byte(nil), request.LeaseId...), ExpiresAtUnixMs: expires.UnixMilli()}, nil
}

func (s *Service) ReleaseConnectionLease(ctx context.Context, machine, cert []byte, request *pb.ConnectionLeaseRelease) (*pb.ConnectionLeaseAck, error) {
	if request == nil || len(request.LeaseId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy lease release")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.lockLeaseSession(ctx, tx, machine, cert, request.Session); err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM connection_leases WHERE id=? AND assignment_id=?`, request.LeaseId, machine)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	count, _ := result.RowsAffected()
	return &pb.ConnectionLeaseAck{Released: count == 1}, nil
}
