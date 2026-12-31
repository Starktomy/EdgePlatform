package metering

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	maxBatchLines   = 4096
	maxBatchPayload = 4 << 20
	maxBatchSkew    = 5 * time.Minute
)

var (
	ErrInvalid  = errors.New("invalid usage batch")
	ErrConflict = errors.New("conflicting usage batch")
)

type Service struct {
	db *sql.DB
}

func New(db *sql.DB) *Service {
	return &Service{db: db}
}

// Ingest stores one immutable worker batch. Semantic problems return a
// QUARANTINE acknowledgement and nil error so the sender cannot retry a
// permanently invalid envelope forever. Storage failures remain retryable.
func (s *Service) Ingest(ctx context.Context, machineID []byte, batch *control.UsageBatch) (*control.UsageAck, error) {
	ack := &control.UsageAck{}
	if batch != nil {
		ack.BatchId = append([]byte(nil), batch.BatchId...)
	}
	if s == nil || s.db == nil || len(machineID) != 16 || validateBatch(batch) != nil {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	digest := batchDigest(batch)
	lines := new(control.UsageLines)
	if proto.Unmarshal(batch.Payload, lines) != nil ||
		len(lines.Lines)+len(lines.GrantReturns) == 0 || len(lines.Lines) > 0 && len(lines.GrantReturns) > 0 ||
		len(lines.Lines) > maxBatchLines || len(lines.GrantReturns) > maxBatchLines {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var module uint16
	err = tx.QueryRowContext(ctx, `SELECT module FROM assignments
 WHERE id=? AND machine_id=? AND retired_at IS NULL FOR UPDATE`, batch.AssignmentId, machineID).Scan(&module)
	if errors.Is(err, sql.ErrNoRows) {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}
	if err != nil {
		return nil, err
	}

	if len(lines.GrantReturns) > 0 && module != uint16(control.Module_PROXY) {
		ack.Disposition = control.Disposition_QUARANTINE
		return ack, nil
	}

	var storedDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT envelope_digest FROM usage_batches WHERE id=? FOR UPDATE`, batch.BatchId).Scan(&storedDigest)
	switch {
	case err == nil:
		if string(storedDigest) == string(digest[:]) {
			ack.Disposition = control.Disposition_DUPLICATE
		} else {
			ack.Disposition = control.Disposition_QUARANTINE
		}
		return ack, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}

	err = tx.QueryRowContext(ctx, `SELECT envelope_digest FROM usage_batches
 WHERE assignment_id=? AND meter_epoch=? AND seq=? FOR UPDATE`,
		batch.AssignmentId, batch.MeterEpoch, batch.Sequence).Scan(&storedDigest)
	switch {
	case err == nil:
		if string(storedDigest) == string(digest[:]) {
			ack.Disposition = control.Disposition_DUPLICATE
		} else {
			ack.Disposition = control.Disposition_QUARANTINE
		}
		return ack, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}

	for _, line := range lines.Lines {
		if validateLine(line, module) != nil {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO usage_batches
 (id,assignment_id,meter_epoch,seq,envelope_digest,policy_revision,start_ms,end_ms,accepted_at,settled_at)
 VALUES(?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`,
		batch.BatchId, batch.AssignmentId, batch.MeterEpoch, batch.Sequence, digest[:],
		batch.PolicyRevision, batch.FromUnixMs, batch.ToUnixMs); err != nil {
		return nil, err
	}

	if len(lines.Lines) > 0 {
		if err = storeCharges(ctx, tx, batch, lines.Lines); errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		} else if err != nil {
			return nil, err
		}
		if err = IndexUsageBatch(ctx, tx, batch.BatchId); err != nil {
			return nil, err
		}
	}
	if err = advanceCheckpoint(ctx, tx, batch.AssignmentId, batch.MeterEpoch, batch.Sequence); err != nil {
		return nil, err
	}
	if len(lines.GrantReturns) > 0 {
		if err = recordReturns(ctx, tx, batch, lines.GrantReturns); errors.Is(err, ErrInvalid) || errors.Is(err, ErrConflict) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		} else if err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	ack.BatchId = append([]byte(nil), batch.BatchId...)
	ack.Disposition = control.Disposition_STORED
	return ack, nil
}

func validateBatch(batch *control.UsageBatch) error {
	if batch == nil || len(batch.BatchId) != 16 || len(batch.AssignmentId) != 16 ||
		len(batch.MeterEpoch) != 16 || batch.Sequence == 0 || batch.PolicyRevision == 0 ||
		batch.FromUnixMs <= 0 || batch.ToUnixMs <= batch.FromUnixMs ||
		len(batch.Payload) == 0 || len(batch.Payload) > maxBatchPayload ||
		len(batch.PayloadSha256) != sha256.Size {
		return ErrInvalid
	}
	sum := sha256.Sum256(batch.Payload)
	if string(sum[:]) != string(batch.PayloadSha256) {
		return ErrInvalid
	}
	now := time.Now().UnixMilli()
	if batch.FromUnixMs > now+maxBatchSkew.Milliseconds() || batch.ToUnixMs > now+maxBatchSkew.Milliseconds() {
		return ErrInvalid
	}
	return nil
}

func validateLine(line *control.UsageLine, module uint16) error {
	if line == nil || len(line.EntitlementId) != 16 || len(line.ResourceId) != 16 || line.Quantity == 0 {
		return ErrInvalid
	}
	if line.UploadBytes > math.MaxUint64-line.DownloadBytes {
		return ErrInvalid
	}
	switch module {
	case 4:
		if line.Metric != "proxy_transfer" || line.Quantity != line.UploadBytes+line.DownloadBytes ||
			len(line.PrincipalId) != 16 || len(line.CredentialId) != 16 || line.CredentialGeneration == 0 ||
			len(line.QuotaGrantId) != 16 || (len(line.EndpointId) != 0 && len(line.EndpointId) != 16) {
			return ErrInvalid
		}
	case 3:
		if len(line.PrincipalId)+len(line.CredentialId)+len(line.QuotaGrantId)+len(line.EndpointId) != 0 ||
			line.CredentialGeneration != 0 || line.UploadBytes != 0 {
			return ErrInvalid
		}
		switch line.Metric {
		case "cdn_delivery", "cdn_bandwidth_sample":
			if line.Quantity != line.DownloadBytes {
				return ErrInvalid
			}
		case "cdn_request":
			if line.DownloadBytes != 0 {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func advanceCheckpoint(ctx context.Context, tx *sql.Tx, assignment, epoch []byte, seq uint64) error {
	var contiguous, maxSeen uint64
	err := tx.QueryRowContext(ctx, `SELECT contiguous_seq,max_seen FROM meter_checkpoints
 WHERE assignment_id=? AND meter_epoch=? FOR UPDATE`, assignment, epoch).Scan(&contiguous, &maxSeen)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `INSERT INTO meter_checkpoints
 (id,assignment_id,meter_epoch,contiguous_seq,max_seen,gaps) VALUES(RANDOM_BYTES(16),?,?,0,?,'[]')`,
			assignment, epoch, seq)
		if err != nil {
			return err
		}
		contiguous, maxSeen = 0, seq
	} else if err != nil {
		return err
	} else if seq > maxSeen {
		maxSeen = seq
	}
	if contiguous < math.MaxUint64 && seq == contiguous+1 {
		contiguous = seq
		// A delayed batch may close a long gap. Scan the ordered unique
		// sequence index in chunks, stopping at the first missing sequence.
		for contiguous < maxSeen {
			rows, err := tx.QueryContext(ctx, `SELECT seq FROM usage_batches
 WHERE assignment_id=? AND meter_epoch=? AND seq>? ORDER BY seq LIMIT 4096`, assignment, epoch, contiguous)
			if err != nil {
				return err
			}
			gap := false
			n := 0
			for rows.Next() {
				var next uint64
				if err := rows.Scan(&next); err != nil {
					rows.Close()
					return err
				}
				if next != contiguous+1 {
					gap = true
					break
				}
				contiguous = next
				n++
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			if gap || n == 0 {
				break
			}
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE meter_checkpoints SET contiguous_seq=?,max_seen=? WHERE assignment_id=? AND meter_epoch=?`,
		contiguous, maxSeen, assignment, epoch)
	return err
}

func batchDigest(batch *control.UsageBatch) [32]byte {
	normalized := &control.UsageBatch{
		AssignmentId: batch.AssignmentId, MeterEpoch: batch.MeterEpoch,
		Sequence: batch.Sequence, FromUnixMs: batch.FromUnixMs, ToUnixMs: batch.ToUnixMs,
		PayloadSha256: batch.PayloadSha256, PolicyRevision: batch.PolicyRevision,
	}
	raw, _ := proto.MarshalOptions{Deterministic: true}.Marshal(normalized)
	var input [8]byte
	binary.BigEndian.PutUint64(input[:], batch.Sequence)
	hash := sha256.New()
	hash.Write(batch.BatchId)
	hash.Write(raw)
	hash.Write(input[:])
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func scaledUnits(quantity, numerator, denominator uint64) (uint64, error) {
	if denominator == 0 {
		return 0, ErrInvalid
	}
	if numerator == 0 {
		return 0, nil
	}
	product := new(big.Int).Mul(new(big.Int).SetUint64(quantity), new(big.Int).SetUint64(numerator))
	product.Add(product, new(big.Int).SetUint64(denominator-1))
	product.Quo(product, new(big.Int).SetUint64(denominator))
	if !product.IsUint64() {
		return 0, ErrInvalid
	}
	return product.Uint64(), nil
}
