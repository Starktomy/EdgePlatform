package machinestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// PublishDevelopmentCDN accepts an operator's complete instance snapshot. The
// dev stack has one CDN instance per enrolled machine. No private key is sent.
func PublishDevelopmentCDN(ctx context.Context, db *sql.DB, machine []byte, base uint64, plan *artifact.CDNPlan, expires time.Time) (uint64, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var org []byte
	if err = tx.QueryRowContext(ctx, "SELECT org_id FROM machines WHERE id=? AND lifecycle IN ('enrolled','online','unknown') FOR UPDATE", machine).Scan(&org); err != nil {
		return 0, err
	}
	var assignment, resource []byte
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT id,resource_id,desired_rev FROM assignments
        WHERE machine_id=? AND module=3 AND retired_at IS NULL FOR UPDATE`, machine).Scan(&assignment, &resource, &revision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if revision != base || base == ^uint64(0) {
		return 0, errors.New("CDN version conflict")
	}
	revision++
	if errors.Is(err, sql.ErrNoRows) {
		assignment, resource = releaseID(), releaseID()
		_, err = tx.ExecContext(ctx, `INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state)
            VALUES(?,?,?,3,?,?,'planned')`, assignment, org, machine, resource, revision)
		if err != nil {
			return 0, err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE assignments SET desired_rev=?,state=IF(active_rev=0,'preparing',state) WHERE id=?`, revision, assignment)
	if err != nil {
		return 0, err
	}
	wire := proto.MarshalOptions{Deterministic: true}
	raw, err := wire.Marshal(plan)
	if err != nil {
		return 0, err
	}
	content := sha256.Sum256(raw)
	target := &pb.Target{Module: pb.Module_CDN, ResourceId: resource, AssignmentId: assignment}
	version := &pb.Version{Target: target, Revision: revision, ContentSha256: content[:]}
	manifest, err := wire.Marshal(&artifact.Manifest{MachineId: machine, Desired: version, SchemaVersion: 1, ExpiresAtMs: expires.UnixMilli(), Payload: &artifact.Manifest_Cdn{Cdn: plan}})
	if err != nil || len(manifest) > 4<<20 {
		return 0, errors.New("invalid CDN manifest")
	}
	digest := sha256.Sum256(manifest)
	i := &pb.Instruction{OperationId: releaseID(), JobId: releaseID(), Desired: version,
		Phase: pb.Phase_APPLY, FullSnapshot: true, ArtifactId: releaseID(), ArtifactSha256: digest[:], ExecuteBeforeUnix: expires.Unix()}
	encoded, err := wire.Marshal(i)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cdn_releases(operation_id,machine_id,assignment_id,revision,artifact_id,instruction,cdn_manifest,expires_at)
        VALUES(?,?,?,?,?,?,?,?)`, i.OperationId, machine, assignment, revision, i.ArtifactId, encoded, manifest, expires)
	if err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET cdn_manifest=NULL WHERE machine_id=? AND revision<? AND cdn_manifest IS NOT NULL`, machine, revision); err != nil {
		return 0, err
	}
	return revision, tx.Commit()
}

func (s *Service) nextCDNRelease(ctx context.Context, c *session) (*pb.Instruction, error) {
	var i pb.Instruction
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT r.instruction FROM cdn_releases r
           JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.retired_at IS NULL
           WHERE r.machine_id=? AND r.revision>? AND r.cdn_manifest IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
           AND (r.verified IS NULL OR r.verified=1) ORDER BY r.revision DESC LIMIT 1 FOR UPDATE`, c.machine, c.cdnRevision).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = proto.Unmarshal(raw, &i); err != nil {
			return err
		}
		if i.CoordinatorEpoch == 0 {
			i.CoordinatorEpoch = c.wire.Epoch
		}
		raw, err = proto.Marshal(&i)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET instruction=?,first_epoch=?,last_dispatch_epoch=? WHERE operation_id=?`, raw, i.CoordinatorEpoch, c.wire.Epoch, i.OperationId)
		return err
	})
	if err != nil || i.Desired == nil {
		return nil, err
	}
	c.cdnRevision = i.Desired.Revision
	c.cdnPending = &i
	return &i, nil
}

func (s *Service) CDNArtifact(ctx context.Context, machine, cert []byte, r *pb.ArtifactRequest) ([]byte, error) {
	w, t := r.GetSession(), r.GetTarget()
	if !policy.CDNTarget(t) || len(r.ArtifactId) != 16 || r.Offset != 0 || len(w.GetSessionId()) != 16 || w.Epoch == 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid CDN request")
	}
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT r.cdn_manifest FROM cdn_releases r
        JOIN assignments a ON a.id=r.assignment_id AND a.desired_rev=r.revision AND a.retired_at IS NULL
        JOIN machine_sessions s ON s.machine_id=r.machine_id AND s.epoch=r.last_dispatch_epoch
        JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.lifecycle='online'
        JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
        WHERE r.artifact_id=? AND r.machine_id=? AND r.assignment_id=? AND a.resource_id=? AND s.cert_digest=?
        AND s.session_id=? AND s.epoch=? AND s.owner_api=? AND r.cdn_manifest IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
        AND s.lease_until>UTC_TIMESTAMP(6) AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)`,
		r.ArtifactId, machine, t.AssignmentId, t.ResourceId, cert, w.SessionId, w.Epoch, s.owner).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "CDN artifact unavailable")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "CDN artifact unavailable")
	}
	return data, nil
}

func (s *Service) cdnReceipt(ctx context.Context, c *session, r *pb.Result) (*pb.ControlFrame, error) {
	if !c.cdn || len(r.GetReceiptId()) != 16 {
		return nil, status.Error(codes.InvalidArgument, "unexpected CDN result")
	}
	ack := &pb.ReceiptAck{ReceiptId: r.ReceiptId, Disposition: pb.Disposition_QUARANTINE}
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var raw, stored, previous []byte
		var first, last, seen uint64
		var expired bool
		err := tx.QueryRowContext(ctx, `SELECT instruction,first_epoch,last_dispatch_epoch,receipt_id,result_digest,
        COALESCE(executed_under_epoch,0),expires_at<=UTC_TIMESTAMP(6)
        FROM cdn_releases WHERE operation_id=? AND machine_id=? AND first_epoch IS NOT NULL FOR UPDATE`, r.OperationId, c.machine).
			Scan(&raw, &first, &last, &stored, &previous, &seen, &expired)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var i pb.Instruction
		if err = proto.Unmarshal(raw, &i); err != nil {
			return err
		}
		if !policy.ValidCDNReceipt(r, &i) || r.ExecutedUnderEpoch < first || r.ExecutedUnderEpoch > last || last > c.wire.Epoch {
			return nil
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(encoded)
		if bytes.Equal(stored, r.ReceiptId) {
			if bytes.Equal(digest[:], previous) {
				ack.Disposition = pb.Disposition_DUPLICATE
			}
			return nil
		}
		if seen == r.ExecutedUnderEpoch {
			return nil
		}
		if seen > r.ExecutedUnderEpoch || expired {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return nil
		}
		ok := r.State == pb.ResultState_VERIFIED
		_, err = tx.ExecContext(ctx, `UPDATE cdn_releases SET receipt_id=?,result_digest=?,verified=?,error_code=?,executed_under_epoch=?,received_at=UTC_TIMESTAMP(6) WHERE operation_id=?`,
			r.ReceiptId, digest[:], ok, r.ErrorCode, r.ExecutedUnderEpoch, r.OperationId)
		if err != nil {
			return err
		}
		v := i.Desired
		_, err = tx.ExecContext(ctx, `UPDATE assignments SET state=IF(?, 'active', IF(active_rev=0,'failed','degraded')),
            active_rev=IF(?,?,active_rev),active_digest=IF(?,?,active_digest)
            WHERE id=? AND machine_id=? AND desired_rev=? AND retired_at IS NULL`,
			ok, ok, v.Revision, ok, v.ContentSha256, v.Target.AssignmentId, c.machine, v.Revision)
		ack.Disposition = pb.Disposition_STORED
		return err
	})
	if err != nil {
		var duplicate *mysql.MySQLError
		if !errors.As(err, &duplicate) || duplicate.Number != 1062 {
			return nil, err
		}
		ack.Disposition = pb.Disposition_QUARANTINE
	}
	if c.cdnPending != nil && bytes.Equal(c.cdnPending.OperationId, r.OperationId) && ack.Disposition != pb.Disposition_QUARANTINE {
		c.cdnPending = nil
	}
	return &pb.ControlFrame{Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}, nil
}
