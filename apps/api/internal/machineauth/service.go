package machineauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"
	"edge.local/platform/contracts/device"
	pb "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/status"
)

func dbError(err error) error {
	var sqlErr *mysql.MySQLError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return denied
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return status.FromContextError(err).Err()
	case errors.As(err, &sqlErr) && sqlErr.Number == 1062:
		return conflict
	default:
		return unavailable
	}
}

type machine struct {
	id, org []byte
	state   string
	epoch   uint64
}

func (m machine) active() bool {
	switch m.state {
	case "enrolled", "online", "unknown", "draining":
		return true
	}
	return false
}

// Serialize credential changes and revocation on the machine row before
// locking individual tokens or certificates.
func lockMachine(ctx context.Context, tx *sql.Tx, id []byte) (machine, error) {
	m := machine{id: id}
	err := tx.QueryRowContext(ctx, `SELECT org_id,lifecycle,auth_epoch FROM machines
 WHERE id=? AND auth_epoch>0 FOR UPDATE`, id).Scan(&m.org, &m.state, &m.epoch)
	if err != nil {
		return machine{}, dbError(err)
	}
	return m, nil
}

// Enroll consumes a scoped token and records the signed leaf, state change
// and audit entry in one transaction. Exact retries recover the stored DER.
func (s *Service) Enroll(ctx context.Context, in *pb.Enrollment) (*pb.Certificate, error) {
	if len(in.GetToken()) != 32 || len(in.GetProof()) != ed25519.SignatureSize {
		return nil, invalid
	}
	key, err := requestKey(in.EnrollmentId, in.CsrDer)
	if err != nil {
		return nil, err
	}
	msg := device.EnrollmentProof(in.Token, in.EnrollmentId, in.CsrDer)
	if !ed25519.Verify(key, msg, in.Proof) {
		return nil, denied
	}
	token, digest := sha256.Sum256(in.Token), sha256.Sum256(msg)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, dbError(err)
	}
	defer tx.Rollback()

	var machineID []byte
	err = tx.QueryRowContext(ctx, "SELECT machine_id FROM enrollments WHERE token_digest=?", token[:]).Scan(&machineID)
	if errors.Is(err, sql.ErrNoRows) {
		return s.enrollWithDiscoveryTx(ctx, tx, in, key, token, digest)
	}
	if err != nil {
		return nil, dbError(err)
	}
	m, err := lockMachine(ctx, tx, machineID)
	if err != nil {
		return nil, err
	}
	var requestID, stored, ref []byte
	var consumed bool
	err = tx.QueryRowContext(ctx, `SELECT request_id,request_digest,certificate_ref,consumed_at IS NOT NULL
 FROM enrollments WHERE token_digest=? AND machine_id=? AND expires_at>UTC_TIMESTAMP(6) FOR UPDATE`,
		token[:], m.id).Scan(&requestID, &stored, &ref, &consumed)
	if err != nil {
		return nil, dbError(err)
	}
	if consumed {
		if !m.active() || !bytes.Equal(in.EnrollmentId, requestID) || !bytes.Equal(stored, digest[:]) {
			return nil, denied
		}
		return s.recover(ctx, tx, m, ref, nil, requestID, stored)
	}
	if m.state != "created" || !lifecycle.Allowed("machines", m.state, "enrolled") {
		return nil, denied
	}
	c, err := s.issue(ctx, tx, m, key, in.EnrollmentId, digest[:], nil)
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE enrollments SET request_id=?,request_digest=?,certificate_ref=?,consumed_at=UTC_TIMESTAMP(6)
 WHERE token_digest=? AND machine_id=? AND expires_at>UTC_TIMESTAMP(6) AND consumed_at IS NULL`,
		in.EnrollmentId, digest[:], c.digest[:], token[:], m.id)
	if err != nil {
		return nil, dbError(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, denied
	}
	_, err = tx.ExecContext(ctx, `UPDATE machines SET lifecycle='enrolled' WHERE id=? AND lifecycle='created'`, m.id)
	if err != nil {
		return nil, dbError(err)
	}
	if err = tx.Commit(); err != nil {
		return nil, dbError(err)
	}
	return s.response(c), nil
}

func discoveryMachineName(prefix string, seq uint32, machineID []byte) string {
	return fmt.Sprintf("%s-%02d-%s", prefix, seq, hex.EncodeToString(machineID[:3]))
}

func (s *Service) enrollWithDiscoveryTx(ctx context.Context, tx *sql.Tx, in *pb.Enrollment, key ed25519.PublicKey, token, digest [32]byte) (*pb.Certificate, error) {
	var discID, orgID []byte
	var prefix, faultDomain string
	var maxUses, usedCount uint32
	var expiresAt time.Time
	var revokedAt sql.NullTime
	err := tx.QueryRowContext(ctx, `SELECT id,org_id,name_prefix,fault_domain,max_uses,used_count,expires_at,revoked_at
 FROM discovery_tokens WHERE token_digest=? FOR UPDATE`, token[:]).Scan(
		&discID, &orgID, &prefix, &faultDomain, &maxUses, &usedCount, &expiresAt, &revokedAt)
	if err != nil {
		return nil, dbError(err)
	}
	reqTokenDigest := sha256.Sum256(append(slices.Clone(in.Token), in.EnrollmentId...))
	var existingMachineID, reqID, stored, ref []byte
	var consumed bool
	err = tx.QueryRowContext(ctx, `SELECT machine_id,request_id,request_digest,certificate_ref,consumed_at IS NOT NULL
 FROM enrollments WHERE token_digest=? FOR UPDATE`, reqTokenDigest[:]).Scan(&existingMachineID, &reqID, &stored, &ref, &consumed)
	if err == nil {
		m, err := lockMachine(ctx, tx, existingMachineID)
		if err != nil {
			return nil, err
		}
		if !consumed || !m.active() || !bytes.Equal(in.EnrollmentId, reqID) || !bytes.Equal(stored, digest[:]) {
			return nil, denied
		}
		return s.recover(ctx, tx, m, ref, nil, reqID, stored)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, dbError(err)
	}
	if revokedAt.Valid || !expiresAt.UTC().After(time.Now().UTC()) || usedCount >= maxUses {
		return nil, denied
	}
	res, err := tx.ExecContext(ctx, `UPDATE discovery_tokens SET used_count=used_count+1
 WHERE id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) AND used_count<max_uses`, discID)
	if err != nil {
		return nil, dbError(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return nil, denied
	}
	machineID := make([]byte, 16)
	if _, err := rand.Read(machineID); err != nil {
		return nil, unavailable
	}
	name := discoveryMachineName(prefix, usedCount+1, machineID)
	if _, err := tx.ExecContext(ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,?,?,'enrolled',1,'[]')`, machineID, orgID, name, faultDomain); err != nil {
		return nil, dbError(err)
	}
	poolMemberID := make([]byte, 16)
	if _, err := rand.Read(poolMemberID); err != nil {
		return nil, unavailable
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pool_members(id,machine_id,pool_id,drain,weight)
 VALUES(?,?,UNHEX('00000000000000000000000000000002'),0,1)`, poolMemberID, machineID); err != nil {
		return nil, dbError(err)
	}
	m := machine{id: machineID, org: orgID, state: "enrolled", epoch: 1}
	c, err := s.issue(ctx, tx, m, key, in.EnrollmentId, digest[:], nil)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO enrollments(token_digest,machine_id,request_id,request_digest,expires_at,certificate_ref,consumed_at)
 VALUES(?,?,?,?,?,?,UTC_TIMESTAMP(6))`, reqTokenDigest[:], machineID, in.EnrollmentId, digest[:], expiresAt.UTC(), c.digest[:]); err != nil {
		return nil, dbError(err)
	}
	if err := tx.Commit(); err != nil {
		return nil, dbError(err)
	}
	return s.response(c), nil
}

// Authenticate requires the peer leaf from a verified mTLS transport. Check
// current database authorization on every call, even on an existing stream.
func (s *Service) Authenticate(ctx context.Context, peer *x509.Certificate) ([]byte, error) {
	if peer == nil {
		return nil, denied
	}
	c, err := s.verify(peer.Raw)
	if err != nil {
		return nil, err
	}
	if err = authorize(ctx, s.db, c); err != nil {
		return nil, err
	}
	return c.machineID, nil
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func authorize(ctx context.Context, db queryer, c *leaf) error {
	var m machine
	err := db.QueryRowContext(ctx, `SELECT m.lifecycle FROM machines m
 JOIN machine_credentials c ON c.machine_id=m.id AND c.auth_epoch=m.auth_epoch
 WHERE m.id=? AND m.auth_epoch>0 AND c.cert_digest=? AND c.public_key_digest=? AND c.leaf_der=?
 AND c.revoked_at IS NULL AND c.expires_at>UTC_TIMESTAMP(6)`,
		c.machineID, c.digest[:], c.keyDigest[:], c.cert.Raw).Scan(&m.state)
	if err != nil {
		return dbError(err)
	}
	if !m.active() {
		return denied
	}
	return nil
}

// Renew requires a verified mTLS peer and a fresh key. The original leaf
// remains usable for at most five minutes during the handover.
func (s *Service) Renew(ctx context.Context, peer *x509.Certificate, in *pb.Renewal) (*pb.Certificate, error) {
	if peer == nil {
		return nil, denied
	}
	parent, err := s.verify(peer.Raw)
	if err != nil {
		return nil, err
	}
	key, err := requestKey(in.GetRequestId(), in.GetCsrDer())
	if err != nil {
		return nil, err
	}
	keyDigest := sha256.Sum256(key)
	if keyDigest == parent.keyDigest {
		return nil, invalid
	}
	digest := sha256.Sum256(in.CsrDer)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, dbError(err)
	}
	defer tx.Rollback()
	m, err := lockMachine(ctx, tx, parent.machineID)
	if err != nil {
		return nil, err
	}
	if err = authorize(ctx, tx, parent); err != nil {
		return nil, err
	}

	// A rotated parent has exactly one successor. The overlap only permits
	// retrieving that same response. Never create a second branch, even if
	// the existing child has since been revoked.
	var ref, requestID, stored []byte
	err = tx.QueryRowContext(ctx, `SELECT cert_digest,request_id,request_digest FROM machine_credentials
 WHERE parent_digest=? FOR UPDATE`, parent.digest[:]).Scan(&ref, &requestID, &stored)
	if err == nil {
		if !bytes.Equal(requestID, in.RequestId) || !bytes.Equal(stored, digest[:]) {
			return nil, conflict
		}
		return s.recover(ctx, tx, m, ref, parent.digest[:], requestID, stored)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, dbError(err)
	}
	var reused bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_credentials
 WHERE machine_id=? AND public_key_digest=?)`, m.id, keyDigest[:]).Scan(&reused)
	if err != nil {
		return nil, dbError(err)
	}
	if reused {
		return nil, invalid
	}
	c, err := s.issue(ctx, tx, m, key, in.RequestId, digest[:], parent.digest[:])
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE machine_credentials
 SET expires_at=LEAST(expires_at,UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE)
 WHERE cert_digest=?`, parent.digest[:])
	if err != nil {
		return nil, dbError(err)
	}
	if err = authorize(ctx, tx, parent); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, dbError(err)
	}
	return s.response(c), nil
}

func (s *Service) issue(ctx context.Context, tx *sql.Tx, m machine, key ed25519.PublicKey, id, digest, parent []byte) (*leaf, error) {
	c, err := s.sign(m.id, key)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_credentials
 (cert_digest,machine_id,public_key_digest,auth_epoch,expires_at,leaf_der,request_id,request_digest,parent_digest)
 VALUES(?,?,?,?,?,?,?,?,?)`, c.digest[:], m.id, c.keyDigest[:], m.epoch, c.cert.NotAfter.UTC().Format(time.DateTime), c.cert.Raw, id, digest, parent)
	if err != nil {
		return nil, dbError(err)
	}
	action := "machine.enrolled"
	if parent != nil {
		action = "machine.renewed"
	}
	var auditID [16]byte
	rand.Read(auditID[:])
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,before_digest,after_digest,recorded_at)
 VALUES(?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
		auditID[:], m.org, "machine:"+c.cert.Subject.CommonName, action, m.id, id, parent, c.digest[:])
	if err != nil {
		return nil, dbError(err)
	}
	return c, nil
}

// Recover only an exact request whose leaf is still current. A rotated key
// cannot regain a credential using the original token or an older ancestor.
func (s *Service) recover(ctx context.Context, tx *sql.Tx, m machine, ref, parent, id, digest []byte) (*pb.Certificate, error) {
	var der, keyDigest []byte
	err := tx.QueryRowContext(ctx, `SELECT c.leaf_der,c.public_key_digest FROM machine_credentials c
 WHERE c.machine_id=? AND c.cert_digest=? AND c.auth_epoch=? AND c.parent_digest <=> ?
 AND c.request_id=? AND c.request_digest=? AND c.revoked_at IS NULL AND c.expires_at>UTC_TIMESTAMP(6)
 AND NOT EXISTS(SELECT 1 FROM machine_credentials child WHERE child.parent_digest=c.cert_digest)
 FOR UPDATE`, m.id, ref, m.epoch, parent, id, digest).Scan(&der, &keyDigest)
	if err != nil {
		return nil, dbError(err)
	}
	c, err := s.verify(der)
	if err != nil || !bytes.Equal(c.digest[:], ref) || !bytes.Equal(c.machineID, m.id) || !bytes.Equal(c.keyDigest[:], keyDigest) {
		return nil, denied
	}
	return s.response(c), nil
}
