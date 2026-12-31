package machinestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"edge.local/platform/apps/api/internal/machineresources"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/provision"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

var errSingboxCapabilityMissing = errors.New("singbox capability missing")

// nextSingboxRelease dispatches or refreshes the subscription sing-box plan
// for a machine. A machine has at most one PROXY assignment, so forward proxy
// and sing-box controls are mutually exclusive at publication time.
func (s *Service) nextSingboxRelease(ctx context.Context, c *session) (*pb.Instruction, error) {
	c.expirePending(time.Now().Unix())
	if c.proxyPending != nil {
		return nil, nil
	}
	if len(s.secret) < 32 {
		return nil, status.Error(codes.FailedPrecondition, "sing-box plan signer unavailable")
	}
	var instruction *pb.Instruction
	var controlRev uint64
	var withheld bool
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var revision uint64
		var ttl uint32
		err := tx.QueryRowContext(ctx, `SELECT revision,ttl_seconds FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, c.machine).Scan(&revision, &ttl)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		controlRev = revision
		if ttl < 15 || ttl > 86400 {
			return status.Error(codes.FailedPrecondition, "invalid sing-box release lease")
		}
		var encoded, recipient []byte
		var first, last uint64
		var refresh, retry, requires114 bool
		var verified sql.NullBool
		err = tx.QueryRowContext(ctx, `SELECT instruction,cert_digest,first_epoch,last_dispatch_epoch,requires_v114,
 verified,(expires_at<=UTC_TIMESTAMP(6)+INTERVAL ? SECOND OR bindings_indexed=FALSE),
 COALESCE(received_at<=UTC_TIMESTAMP(6)-INTERVAL 5 SECOND,FALSE)
 FROM singbox_releases WHERE machine_id=? AND revision=? FOR UPDATE`, min(ttl/3, 30), c.machine, revision).
			Scan(&encoded, &recipient, &first, &last, &requires114, &verified, &refresh, &retry)
		if errors.Is(err, sql.ErrNoRows) {
			if err := provision.PrepareAssignmentTx(ctx, tx, c.machine, c.org, revision); err != nil {
				return err
			}
			return stageAndDecodeSingboxTx(ctx, tx, s, c, revision, ttl, &instruction)
		}
		if err != nil {
			return err
		}
		if requires114 && !c.singbox114 {
			withheld = true
			return nil
		}
		if refresh || !bytes.Equal(recipient, c.cert) || verified.Valid && !verified.Bool && retry {
			if revision == ^uint64(0) {
				return status.Error(codes.FailedPrecondition, "sing-box revision exhausted")
			}
			revision++
			if _, err := tx.ExecContext(ctx, `UPDATE singbox_controls SET revision=?,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=?`, revision, c.machine); err != nil {
				return err
			}
			if err := provision.PrepareAssignmentTx(ctx, tx, c.machine, c.org, revision); err != nil {
				return err
			}
			return stageAndDecodeSingboxTx(ctx, tx, s, c, revision, ttl, &instruction)
		}
		if revision <= c.proxyRevision || verified.Valid && !verified.Bool {
			return nil
		}
		var decoded pb.Instruction
		if err := proto.Unmarshal(encoded, &decoded); err != nil {
			return err
		}
		if first == 0 {
			decoded.CoordinatorEpoch = c.wire.Epoch
			encoded, err = proxyMarshal.Marshal(&decoded)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `UPDATE singbox_releases SET instruction=?,first_epoch=?,last_dispatch_epoch=?
 WHERE operation_id=?`, encoded, c.wire.Epoch, c.wire.Epoch, decoded.OperationId)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE singbox_releases SET last_dispatch_epoch=?
 WHERE operation_id=?`, c.wire.Epoch, decoded.OperationId)
		}
		if err != nil {
			return err
		}
		instruction = &decoded
		return nil
	})
	if errors.Is(err, errSingboxCapabilityMissing) {
		c.singboxWithheldRev = controlRev
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if withheld {
		c.singboxWithheldRev = controlRev
		return nil, nil
	}
	if instruction == nil {
		return nil, nil
	}
	c.singboxWithheldRev = 0
	c.proxyPending = instruction
	c.proxyRevision = instruction.Desired.Revision
	return instruction, nil
}

func stageAndDecodeSingboxTx(ctx context.Context, tx *sql.Tx, s *Service, c *session,
	revision uint64, ttl uint32, out **pb.Instruction) error {
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Duration(ttl) * time.Second)
	staged, err := provision.StageReleaseTx(ctx, tx, provision.StageInput{
		Machine: c.machine, Revision: revision, Now: now, Expires: expires,
		Secret: s.secret, CertDigest: c.cert, Epoch: c.wire.Epoch,
	})
	if err != nil {
		if errors.Is(err, provision.ErrCredential) {
			return errIdentity
		}
		var rule *provision.RuleError
		if !c.singbox114 && errors.As(err, &rule) && rule.Code == "singbox_capability_missing" {
			return errSingboxCapabilityMissing
		}
		return err
	}
	var instruction pb.Instruction
	if err := proto.Unmarshal(staged.Instruction, &instruction); err != nil {
		return err
	}
	*out = &instruction
	return nil
}

func (s *Service) singboxArtifact(ctx context.Context, machine, cert []byte, req *pb.ArtifactRequest) ([]byte, error) {
	w := req.GetSession()
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT r.sealed_artifact FROM singbox_releases r
 JOIN singbox_controls c ON c.machine_id=r.machine_id AND c.revision=r.revision
 JOIN assignments a ON a.id=r.machine_id AND a.machine_id=r.machine_id AND a.module=4
  AND a.resource_id=r.machine_id AND a.desired_rev=r.revision AND a.retired_at IS NULL
 JOIN machine_sessions s ON s.machine_id=r.machine_id AND s.cert_digest=r.cert_digest
 JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.lifecycle='online'
 JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
 WHERE r.artifact_id=? AND r.machine_id=? AND r.cert_digest=? AND r.last_dispatch_epoch=s.epoch
 AND s.session_id=? AND s.epoch=? AND s.owner_api=?
 AND r.sealed_artifact IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
 AND s.lease_until>UTC_TIMESTAMP(6) AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)`,
		req.ArtifactId, machine, cert, w.SessionId, w.Epoch, s.owner).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "proxy artifact unavailable")
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "proxy artifact unavailable")
	}
	return data, nil
}

func recordSingboxReceipt(ctx context.Context, tx *sql.Tx, c *session, r *pb.Result) (pb.Disposition, error) {
	if !c.singbox || len(r.OperationId) != 16 || r.ExecutedUnderEpoch == 0 ||
		r.ExecutedUnderEpoch > c.wire.Epoch || !proto.Equal(r.GetRequested().GetTarget(), proxyTarget(c.machine)) {
		return pb.Disposition_QUARANTINE, nil
	}
	var current uint64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, c.machine).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return pb.Disposition_SUPERSEDED, nil
		}
		return pb.Disposition_RETRY, err
	}
	var encoded, receipt, previous []byte
	var first, last, revision, storedEpoch uint64
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT instruction,revision,first_epoch,last_dispatch_epoch,receipt_id,result_digest,
 COALESCE(executed_under_epoch,0),expires_at<=UTC_TIMESTAMP(6)
 FROM singbox_releases WHERE operation_id=? AND machine_id=? FOR UPDATE`, r.OperationId, c.machine).
		Scan(&encoded, &revision, &first, &last, &receipt, &previous, &storedEpoch, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return pb.Disposition_QUARANTINE, nil
	}
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	var instruction pb.Instruction
	if err := proto.Unmarshal(encoded, &instruction); err != nil {
		return pb.Disposition_RETRY, err
	}
	if first == 0 || last == 0 || r.ExecutedUnderEpoch < first || r.ExecutedUnderEpoch > last ||
		r.CoordinatorEpoch != first || revision != r.Requested.Revision || revision > current ||
		!validProxyReceipt(r, &instruction) {
		return pb.Disposition_QUARANTINE, nil
	}
	raw, err := proxyMarshal.Marshal(r)
	if err != nil {
		return pb.Disposition_QUARANTINE, err
	}
	digest := sha256.Sum256(raw)
	if bytes.Equal(r.ReceiptId, receipt) {
		if bytes.Equal(previous, digest[:]) {
			return pb.Disposition_DUPLICATE, nil
		}
		return pb.Disposition_QUARANTINE, nil
	}
	if r.ExecutedUnderEpoch == storedEpoch {
		return pb.Disposition_QUARANTINE, nil
	}
	if r.ExecutedUnderEpoch < storedEpoch || expired {
		return pb.Disposition_SUPERSEDED, nil
	}
	verified := r.State == pb.ResultState_VERIFIED
	var errorCode any
	if !verified {
		errorCode = r.ErrorCode
	}
	_, err = tx.ExecContext(ctx, `UPDATE singbox_releases
 SET receipt_id=?,result_digest=?,verified=?,error_code=?,executed_under_epoch=?,received_at=UTC_TIMESTAMP(6)
 WHERE operation_id=?`, r.ReceiptId, digest[:], verified, errorCode, r.ExecutedUnderEpoch, r.OperationId)
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	if verified {
		_, err = tx.ExecContext(ctx, `UPDATE singbox_controls c JOIN singbox_releases r ON r.operation_id=?
 SET c.active_revision=GREATEST(c.active_revision,r.revision),
 c.ready_until=IF(r.revision=c.revision,r.expires_at,c.ready_until),c.updated_at=UTC_TIMESTAMP(6)
 WHERE c.machine_id=r.machine_id`, r.OperationId)
		if err != nil {
			return pb.Disposition_RETRY, err
		}
		err = recordActiveProxyVersion(ctx, tx, c.machine, instruction.Desired)
		if err != nil {
			return pb.Disposition_RETRY, err
		}
		if revision == current {
			_, err = tx.ExecContext(ctx, `UPDATE proxy_endpoint_targets t
 JOIN proxy_endpoint_placements p ON p.endpoint_id=t.endpoint_id AND p.machine_id=t.assignment_id AND p.enabled=TRUE
 SET t.ready_until=(SELECT s.expires_at FROM singbox_releases s WHERE s.operation_id=?)
 WHERE t.assignment_id=?`, r.OperationId, c.machine)
			if err != nil {
				return pb.Disposition_RETRY, err
			}
			_, err = tx.ExecContext(ctx, `UPDATE proxy_endpoints e
 JOIN proxy_endpoint_placements p ON p.endpoint_id=e.id
 SET e.published_revision=GREATEST(COALESCE(e.published_revision,0),?)
 WHERE p.machine_id=? AND p.enabled=TRUE`, revision, c.machine)
			if err != nil {
				return pb.Disposition_RETRY, err
			}
		}
	} else if revision == current {
		_, err = tx.ExecContext(ctx, `UPDATE singbox_controls SET ready_until=NULL,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=? AND revision=?`, c.machine, revision)
		if err != nil {
			return pb.Disposition_RETRY, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE assignments
 SET state=IF(active_rev=0,'failed','degraded')
 WHERE id=? AND machine_id=? AND module=4 AND desired_rev=? AND retired_at IS NULL`,
			c.machine, c.machine, revision)
		if err != nil {
			return pb.Disposition_RETRY, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE proxy_endpoint_targets SET ready_until=NULL
 WHERE assignment_id=?`, c.machine)
		if err != nil {
			return pb.Disposition_RETRY, err
		}
	}
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	if err = machineresources.Settle(ctx, tx, instruction.Desired, verified); err != nil {
		return pb.Disposition_RETRY, err
	}
	return pb.Disposition_STORED, nil
}
