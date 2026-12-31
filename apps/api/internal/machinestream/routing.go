package machinestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/machineresources"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const routingCandidate = ` FROM routing_releases rr
 JOIN assignments a ON a.id=rr.assignment_id AND a.machine_id=rr.machine_id AND a.module=2
  AND a.resource_id=rr.machine_id AND a.desired_rev=rr.revision AND a.retired_at IS NULL
 WHERE rr.machine_id=? AND rr.revision>? AND rr.expires_at>UTC_TIMESTAMP(6)
  AND rr.verified IS NULL`

// nextRoutingRelease lazily seals the immutable BIRD/WireGuard plan for the
// current device certificate. A renewed certificate must never receive an
// envelope addressed to its retired key.
func (s *Service) nextRoutingRelease(ctx context.Context, c *session) (*pb.Instruction, error) {
	c.expirePending(time.Now().Unix())
	if c.routingPending != nil {
		return nil, nil
	}
	if s.routing == nil {
		return nil, status.Error(codes.FailedPrecondition, "routing release signer unavailable")
	}
	var instruction *pb.Instruction
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var revision uint64
		err := tx.QueryRowContext(ctx, `SELECT rr.revision`+routingCandidate+` ORDER BY rr.revision DESC LIMIT 1 FOR UPDATE`, c.machine, c.routingRevision).Scan(&revision)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		instruction, err = s.routing.FinalizeReleaseTx(ctx, tx, c.machine, c.cert, revision, c.wire.Epoch)
		return err
	})
	if err != nil || instruction == nil {
		return nil, err
	}
	c.routingRevision = instruction.Desired.Revision
	c.routingPending = instruction
	return instruction, nil
}

func validRoutingTarget(target *pb.Target, machine []byte) bool {
	return target != nil && target.Module == pb.Module_ROUTING && bytes.Equal(target.ResourceId, machine) &&
		len(target.AssignmentId) == 16
}

// RoutingArtifact is reachable only with the same machine certificate, live
// session lease, released assignment and exact dispatched epoch that authorized
// the instruction. The envelope remains encrypted to the machine Ed25519 key.
func (s *Service) RoutingArtifact(ctx context.Context, machine, cert []byte, r *pb.ArtifactRequest) ([]byte, error) {
	w, target := r.GetSession(), r.GetTarget()
	if !validRoutingTarget(target, machine) || len(r.ArtifactId) != 16 || r.Offset != 0 ||
		len(w.GetSessionId()) != 16 || w.Epoch == 0 {
		return nil, status.Error(codes.InvalidArgument, "invalid routing artifact request")
	}
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT rr.sealed_artifact FROM routing_releases rr
 JOIN assignments a ON a.id=rr.assignment_id AND a.machine_id=rr.machine_id AND a.module=2
  AND a.resource_id=rr.machine_id AND a.desired_rev=rr.revision AND a.retired_at IS NULL
 JOIN machine_sessions s ON s.machine_id=rr.machine_id AND s.epoch=rr.last_dispatch_epoch
 JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.lifecycle='online'
 JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
 WHERE rr.artifact_id=? AND rr.machine_id=? AND rr.assignment_id=? AND rr.cert_digest=? AND s.cert_digest=?
  AND s.session_id=? AND s.epoch=? AND s.owner_api=? AND rr.sealed_artifact IS NOT NULL
  AND rr.expires_at>UTC_TIMESTAMP(6) AND s.lease_until>UTC_TIMESTAMP(6)
  AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)`,
		r.ArtifactId, machine, target.AssignmentId, cert, cert, w.SessionId, w.Epoch, s.owner).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "routing artifact unavailable")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "routing artifact unavailable")
	}
	return data, nil
}

func routingResultMatches(result *pb.Result, instruction *pb.Instruction) bool {
	if result == nil || instruction == nil || len(result.ReceiptId) != 16 || !bytes.Equal(result.OperationId, instruction.OperationId) ||
		!proto.Equal(result.Requested, instruction.Desired) || !validRoutingTarget(result.GetRequested().GetTarget(), instruction.GetDesired().GetTarget().GetResourceId()) ||
		result.ExecutedUnderEpoch == 0 || result.CoordinatorEpoch != instruction.CoordinatorEpoch || len(result.BackboneKeys) != 0 ||
		result.Access != nil {
		return false
	}
	switch result.State {
	case pb.ResultState_VERIFIED:
		return result.ErrorCode == "" && proto.Equal(result.Active, instruction.Desired) &&
			(len(result.EvidenceSha256) == 0 || bytes.Equal(result.EvidenceSha256, instruction.Desired.ContentSha256))
	case pb.ResultState_FAILED:
		return result.ErrorCode != "" && len(result.ErrorCode) <= 64 &&
			(result.Active == nil || bytes.Equal(result.Active.GetTarget().GetResourceId(), instruction.Desired.Target.ResourceId))
	default:
		return false
	}
}

func (s *Service) routingReceipt(ctx context.Context, c *session, r *pb.Result) (*pb.ControlFrame, error) {
	if !c.routing || len(r.GetReceiptId()) != 16 || len(r.GetOperationId()) != 16 {
		return nil, status.Error(codes.InvalidArgument, "unexpected routing result")
	}
	ack := &pb.ReceiptAck{ReceiptId: r.ReceiptId, Disposition: pb.Disposition_QUARANTINE}
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var raw, stored, previous, changeID []byte
		var first, last, seen, revision uint64
		var expired bool
		err := tx.QueryRowContext(ctx, `SELECT rr.instruction,rr.first_epoch,rr.last_dispatch_epoch,rr.receipt_id,
 rr.result_digest,COALESCE(rr.executed_under_epoch,0),rr.expires_at<=UTC_TIMESTAMP(6),rr.change_id,rr.revision
 FROM routing_releases rr WHERE rr.operation_id=? AND rr.machine_id=? AND rr.first_epoch IS NOT NULL FOR UPDATE`,
			r.OperationId, c.machine).Scan(&raw, &first, &last, &stored, &previous, &seen, &expired, &changeID, &revision)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var instruction pb.Instruction
		if err = proto.Unmarshal(raw, &instruction); err != nil {
			return err
		}
		if !routingResultMatches(r, &instruction) || r.ExecutedUnderEpoch < first || r.ExecutedUnderEpoch > last || last > c.wire.Epoch {
			return nil
		}
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(encoded)
		if bytes.Equal(stored, r.ReceiptId) {
			if bytes.Equal(previous, digest[:]) {
				ack.Disposition = pb.Disposition_DUPLICATE
			}
			return nil
		}
		if seen != 0 || expired {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return nil
		}
		verified := r.State == pb.ResultState_VERIFIED
		_, err = tx.ExecContext(ctx, `UPDATE routing_releases SET receipt_id=?,result_digest=?,verified=?,error_code=?,
 executed_under_epoch=?,received_at=UTC_TIMESTAMP(6) WHERE operation_id=? AND machine_id=?`,
			r.ReceiptId, digest[:], verified, r.ErrorCode, r.ExecutedUnderEpoch, r.OperationId, c.machine)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE assignments SET state=IF(?, 'active', IF(active_rev=0,'failed','degraded')),
 active_rev=IF(?,?,active_rev),active_digest=IF(?,?,active_digest)
 WHERE id=? AND machine_id=? AND module=2 AND desired_rev=? AND retired_at IS NULL`,
			verified, verified, revision, verified, instruction.Desired.ContentSha256,
			instruction.Desired.Target.AssignmentId, c.machine, revision)
		if err != nil {
			return err
		}
		if err = machineresources.Settle(ctx, tx, instruction.Desired, verified); err != nil {
			return err
		}
		if verified {
			_, err = tx.ExecContext(ctx, `UPDATE change_sets SET state='committed' WHERE id=? AND kind='routing' AND state='released'`, changeID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE change_sets SET state='failed' WHERE id=? AND kind='routing' AND state='released'`, changeID)
		}
		ack.Disposition = pb.Disposition_STORED
		return err
	})
	if err != nil {
		return nil, err
	}
	if c.routingPending != nil && bytes.Equal(c.routingPending.OperationId, r.OperationId) && ack.Disposition != pb.Disposition_QUARANTINE {
		c.routingPending = nil
	}
	return &pb.ControlFrame{Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}, nil
}
