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

// Lock the principal after the authenticated machine. All replicas then see
// a single order of admissions for this account across every machine.
func lockLeasePrincipal(ctx context.Context, tx *sql.Tx, principal []byte) error {
	var exists int
	err := tx.QueryRowContext(ctx, "SELECT 1 FROM proxy_principals WHERE id=? FOR UPDATE", principal).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return status.Error(codes.PermissionDenied, "proxy principal unavailable")
	}
	return err
}

type leasePolicy struct {
	sessions, devices uint64
	expires           time.Time
}

// Re-evaluate the current release and commercial rights on every renewal.
// Only a signed binding with the same endpoint, policy, grant and credential
// generation can continue on a later verified revision.
func proxyLeasePolicy(ctx context.Context, tx *sql.Tx, machine, principal, binding []byte) (leasePolicy, error) {
	var p leasePolicy
	err := tx.QueryRowContext(ctx, `SELECT pp.max_sessions,pp.max_devices,
 LEAST(v.valid_until,c.valid_until,b.valid_until,g.expires_at,UTC_TIMESTAMP(6)+INTERVAL ? SECOND,
 CASE WHEN p.kind='forward' THEN fc.ready_until ELSE LEAST(sc.ready_until,et.ready_until,gr.valid_until) END)
 FROM assignments a
 JOIN proxy_lease_bindings b ON b.assignment_id=a.id AND b.revision=a.active_rev AND b.binding_digest=?
 JOIN proxy_principals p ON p.id=b.principal_id
 JOIN proxy_policies pp ON pp.principal_id=p.id AND pp.id=b.policy_id
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id AND v.generation=b.generation
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN quota_grants g ON g.id=b.grant_id AND g.assignment_id=a.id AND g.entitlement_id=e.id AND g.project_id=e.project_id
 LEFT JOIN forward_control fc ON p.kind='forward' AND fc.id=1 AND fc.machine_id=a.machine_id AND fc.active_revision=a.active_rev
 LEFT JOIN singbox_controls sc ON p.kind='subscription' AND sc.machine_id=a.machine_id AND sc.active_revision=a.active_rev
 LEFT JOIN proxy_endpoint_placements pl ON pl.endpoint_id=b.endpoint_id AND pl.machine_id=a.machine_id AND pl.enabled
 LEFT JOIN proxy_endpoint_targets et ON et.endpoint_id=pl.endpoint_id AND et.assignment_id=a.id
 LEFT JOIN endpoint_realms er ON er.endpoint_id=pl.endpoint_id AND er.realm_id=p.realm_id
 LEFT JOIN proxy_group_members gm ON gm.endpoint_id=er.endpoint_id
 LEFT JOIN proxy_group_rights gr ON gr.group_id=gm.group_id AND gr.entitlement_id=e.id
 WHERE a.id=? AND a.machine_id=a.id AND a.resource_id=a.id AND a.module=4 AND a.state='active'
 AND a.retired_at IS NULL AND p.id=? AND v.revoked_at IS NULL AND e.state='active' AND c.state='active'
 AND v.valid_until>UTC_TIMESTAMP(6) AND c.valid_until>UTC_TIMESTAMP(6) AND b.valid_until>UTC_TIMESTAMP(6) AND g.expires_at>UTC_TIMESTAMP(6)
 AND g.state='active' AND g.consumed<g.reserved AND (g.principal_id IS NULL OR g.principal_id=p.id)
 AND NOT EXISTS(SELECT 1 FROM access_revocations ar WHERE ar.credential_id=p.id AND ar.through_generation>=v.generation)
 AND NOT EXISTS(SELECT 1 FROM credential_versions cv WHERE cv.credential_id=p.id AND cv.generation>v.generation AND cv.revoked_at IS NULL)
 AND NOT EXISTS(SELECT 1 FROM proxy_policies newer WHERE newer.principal_id=p.id AND newer.revision>pp.revision)
 AND ((p.kind='forward' AND fc.ready_until>UTC_TIMESTAMP(6)) OR
 (p.kind='subscription' AND sc.ready_until>UTC_TIMESTAMP(6) AND et.ready_until>UTC_TIMESTAMP(6) AND gr.valid_until>UTC_TIMESTAMP(6)))
 ORDER BY gr.valid_until DESC LIMIT 1 FOR UPDATE`, int(proxyConnectionLeaseTTL/time.Second), binding, machine, principal).
		Scan(&p.sessions, &p.devices, &p.expires)
	if errors.Is(err, sql.ErrNoRows) {
		return p, status.Error(codes.PermissionDenied, "proxy authorization is no longer active")
	}
	return p, err
}

func (s *Service) commitLease(ctx context.Context, tx *sql.Tx, machine, cert []byte, wire *pb.Session, id []byte, expires, previous time.Time) (*pb.ConnectionLease, error) {
	// Statements that waited for a lock may have observed an old UTC_TIMESTAMP.
	if err := s.lockLeaseSession(ctx, tx, machine, cert, wire); err != nil {
		return nil, err
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT UTC_TIMESTAMP(6)").Scan(&now); err != nil {
		return nil, err
	}
	remaining := expires.Sub(now).Milliseconds()
	if remaining <= 0 || !previous.IsZero() && !previous.After(now) {
		return nil, status.Error(codes.NotFound, "proxy lease expired")
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &pb.ConnectionLease{LeaseId: bytes.Clone(id), ExpiresAtUnixMs: expires.UnixMilli(), ValidForMs: remaining}, nil
}

func (s *Service) AcquireConnectionLease(ctx context.Context, machine, cert []byte, r *pb.ConnectionLeaseRequest) (*pb.ConnectionLease, error) {
	if r == nil || len(r.PrincipalId) != 16 || len(r.AssignmentId) != 16 || !bytes.Equal(machine, r.AssignmentId) || len(r.SourceDigest) != 32 || len(r.BindingDigest) != 32 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy lease request")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.lockLeaseSession(ctx, tx, machine, cert, r.Session); err != nil {
		return nil, err
	}
	if err = lockLeasePrincipal(ctx, tx, r.PrincipalId); err != nil {
		return nil, err
	}
	p, err := proxyLeasePolicy(ctx, tx, machine, r.PrincipalId, r.BindingDigest)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM connection_leases WHERE principal_id=? AND expires_at<=UTC_TIMESTAMP(6)`, r.PrincipalId); err != nil {
		return nil, err
	}
	var active, devices uint64
	var known bool
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(slots),0),COUNT(DISTINCT source_digest),COALESCE(MAX(source_digest=?),0)
 FROM connection_leases WHERE principal_id=? AND expires_at>UTC_TIMESTAMP(6)`, r.SourceDigest, r.PrincipalId).Scan(&active, &devices, &known); err != nil {
		return nil, err
	}
	if p.sessions > 0 && active >= p.sessions {
		return nil, status.Error(codes.ResourceExhausted, "proxy connection limit reached")
	}
	if p.devices > 0 && !known && devices >= p.devices {
		return nil, status.Error(codes.ResourceExhausted, "proxy device limit reached")
	}
	id := make([]byte, 16)
	if _, err = rand.Read(id); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO connection_leases
 (id,principal_id,assignment_id,binding_digest,source_digest,slots,expires_at) VALUES(?,?,?,?,?,1,?)`, id, r.PrincipalId, machine, r.BindingDigest, r.SourceDigest, p.expires); err != nil {
		return nil, err
	}
	return s.commitLease(ctx, tx, machine, cert, r.Session, id, p.expires, time.Time{})
}

func (s *Service) RenewConnectionLease(ctx context.Context, machine, cert []byte, r *pb.ConnectionLeaseRenewal) (*pb.ConnectionLease, error) {
	if r == nil || len(r.LeaseId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy lease renewal")
	}
	tx, err := s.transaction(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = s.lockLeaseSession(ctx, tx, machine, cert, r.Session); err != nil {
		return nil, err
	}
	var principal, binding []byte
	var previous time.Time
	missing := status.Error(codes.NotFound, "proxy lease expired")
	if err = tx.QueryRowContext(ctx, "SELECT principal_id FROM connection_leases WHERE id=? AND assignment_id=?", r.LeaseId, machine).Scan(&principal); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, missing
		}
		return nil, err
	}
	if err = lockLeasePrincipal(ctx, tx, principal); err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx, `SELECT binding_digest,expires_at FROM connection_leases
 WHERE id=? AND assignment_id=? AND principal_id=? AND binding_digest IS NOT NULL AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`, r.LeaseId, machine, principal).Scan(&binding, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, missing
	}
	if err != nil {
		return nil, err
	}
	p, err := proxyLeasePolicy(ctx, tx, machine, principal, binding)
	if err != nil {
		return nil, err
	}
	// The expiry can be unchanged when capped by a credential or quota grant.
	if _, err = tx.ExecContext(ctx, "UPDATE connection_leases SET expires_at=? WHERE id=?", p.expires, r.LeaseId); err != nil {
		return nil, err
	}
	return s.commitLease(ctx, tx, machine, cert, r.Session, r.LeaseId, p.expires, previous)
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
