package metering

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"slices"
	"strings"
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

type resolvedLine struct {
	projectID string
	periodID  []byte
	billed    uint64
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

	at := time.UnixMilli(batch.ToUnixMs).UTC()
	resolved := make([]resolvedLine, len(lines.Lines))
	for i, line := range lines.Lines {
		if validateLine(line, module) != nil {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
		period, lineErr := resolveLine(ctx, tx, batch, line, at)
		if errors.Is(lineErr, ErrInvalid) || errors.Is(lineErr, ErrConflict) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		}
		if lineErr != nil {
			return nil, lineErr
		}
		resolved[i] = resolvedLine{projectID: period.projectID, periodID: period.periodID, billed: period.billed}
	}

	if _, err = tx.ExecContext(ctx, `INSERT INTO usage_batches
 (id,assignment_id,meter_epoch,seq,envelope_digest,policy_revision,start_ms,end_ms,accepted_at,settled_at)
 VALUES(?,?,?,?,?,?,?,?,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`,
		batch.BatchId, batch.AssignmentId, batch.MeterEpoch, batch.Sequence, digest[:],
		batch.PolicyRevision, batch.FromUnixMs, batch.ToUnixMs); err != nil {
		return nil, err
	}

	for i, line := range lines.Lines {
		item := resolved[i]
		var principal, credential, generation, grant, endpoint any
		if len(line.PrincipalId) == 16 {
			principal = line.PrincipalId
		}
		if len(line.CredentialId) == 16 {
			credential, generation = line.CredentialId, line.CredentialGeneration
		}
		if len(line.QuotaGrantId) == 16 {
			grant = line.QuotaGrantId
		}
		if len(line.EndpointId) == 16 {
			endpoint = line.EndpointId
		}
		periodID := item.periodID
		if _, err = tx.ExecContext(ctx, `INSERT INTO usage_lines
 (batch_id,line_no,project_id,entitlement_id,resource_id,period_id,principal_id,credential_id,generation,
  grant_id,endpoint_id,metric,upload_bytes,download_bytes,raw_quantity,billed_units,assignment_id)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			batch.BatchId, i, mustHex(item.projectID), line.EntitlementId, line.ResourceId, periodID,
			principal, credential, generation, grant, endpoint, line.Metric,
			line.UploadBytes, line.DownloadBytes, line.Quantity, item.billed, batch.AssignmentId); err != nil {
			return nil, err
		}
	}

	// Acquire quota_periods and quota_grants FOR UPDATE locks in deterministic
	// sorted order across concurrent batches to prevent AB-BA deadlocks.
	order := make([]int, len(lines.Lines))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := bytes.Compare(resolved[a].periodID, resolved[b].periodID); c != 0 {
			return c
		}
		return bytes.Compare(lines.Lines[a].QuotaGrantId, lines.Lines[b].QuotaGrantId)
	})
	for _, i := range order {
		line := lines.Lines[i]
		item := resolved[i]
		if lineErr := applyQuota(ctx, tx, item.periodID, item.billed, line.QuotaGrantId, batch.AssignmentId); errors.Is(lineErr, ErrInvalid) || errors.Is(lineErr, ErrConflict) {
			ack.Disposition = control.Disposition_QUARANTINE
			return ack, nil
		} else if lineErr != nil {
			return nil, lineErr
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

func resolveLine(ctx context.Context, tx *sql.Tx, batch *control.UsageBatch, line *control.UsageLine, at time.Time) (*quotaPeriod, error) {
	assignment := batch.AssignmentId
	if line.Metric == "proxy_transfer" && !bytes.Equal(line.ResourceId, assignment) {
		return nil, ErrInvalid
	}
	var project string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(project_id)) FROM entitlements WHERE id=?`, line.EntitlementId).Scan(&project)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(line.Metric, "cdn_") {
		var owned int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_release_sites s
 JOIN cdn_releases r ON r.operation_id=s.operation_id
 WHERE r.assignment_id=? AND r.revision=? AND r.first_epoch IS NOT NULL
 AND s.site_id=? AND s.project_id=? AND s.entitlement_id=?`, assignment, batch.PolicyRevision, line.ResourceId, mustHex(project), line.EntitlementId).Scan(&owned)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	if len(line.PrincipalId) == 16 {
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM proxy_principals
 WHERE id=? AND project_id=? AND entitlement_id=?`, line.PrincipalId, mustHex(project), line.EntitlementId).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	if len(line.CredentialId) == 16 {
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM credential_versions
 WHERE credential_id=? AND generation=? AND principal_id=?`, line.CredentialId, line.CredentialGeneration, line.PrincipalId).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	if len(line.EndpointId) == 16 {
		var exists int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM endpoint_access WHERE principal_id=? AND endpoint_id=?`, line.PrincipalId, line.EndpointId).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	if line.Metric == "proxy_transfer" {
		// A worker can flush its final one-second window just after the
		// grant (or UTC month) ends. Bill only a window intersecting this
		// grant, at the last covered millisecond. Recheck under lock below.
		var expiry time.Time
		err := tx.QueryRowContext(ctx, `SELECT expires_at FROM quota_grants
 WHERE id=? AND assignment_id=? AND entitlement_id=? AND state='active'`,
			line.QuotaGrantId, assignment, line.EntitlementId).Scan(&expiry)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
		if !at.Before(expiry) {
			if batch.FromUnixMs >= expiry.UnixMilli() || at.Sub(expiry) > 5*time.Second {
				return nil, ErrInvalid
			}
			at = time.UnixMilli(expiry.UnixMilli() - 1).UTC()
		}
	}
	period, err := ensureQuota(ctx, tx, mustHex(project), line.EntitlementId, line.Metric, at)
	if err != nil {
		return nil, err
	}
	if len(line.PeriodId) != 0 && !bytes.Equal(line.PeriodId, period.periodID) {
		return nil, ErrInvalid
	}
	if len(line.QuotaGrantId) == 16 {
		var matched int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM quota_grants
 WHERE id=? AND assignment_id=? AND project_id=? AND entitlement_id=? AND period_id=? AND state='active' AND expires_at>? FOR UPDATE`,
			line.QuotaGrantId, assignment, mustHex(project), line.EntitlementId, period.periodID, at).Scan(&matched)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		if err != nil {
			return nil, err
		}
	}
	period.billed, err = scaledUnits(line.Quantity, period.ratioNum, period.ratioDen)
	if err != nil {
		return nil, err
	}
	return period, nil
}

func applyQuota(ctx context.Context, tx *sql.Tx, periodID []byte, billed uint64, grantID, assignmentID []byte) error {
	var consumed, ceiling, outstanding uint64
	err := tx.QueryRowContext(ctx, `SELECT consumed,ceiling,outstanding FROM quota_periods WHERE id=? FOR UPDATE`, periodID).Scan(&consumed, &ceiling, &outstanding)
	if err != nil {
		return err
	}
	if consumed > math.MaxUint64-billed {
		return ErrInvalid
	}
	total := consumed + billed
	if total > ceiling {
		// Usage is already delivered traffic and must remain auditable. Raise
		// the recorded ceiling; admission enforcement uses grants before this
		// point and never relies on this post-delivery value alone.
		ceiling = total
	}
	if len(grantID) == 16 {
		if billed > outstanding {
			return ErrConflict
		}
		outstanding -= billed
	}
	if _, err = tx.ExecContext(ctx, `UPDATE quota_periods SET consumed=?,ceiling=?,outstanding=? WHERE id=?`, total, ceiling, outstanding, periodID); err != nil {
		return err
	}
	if len(grantID) == 16 && billed > 0 {
		res, err := tx.ExecContext(ctx, `UPDATE quota_grants SET consumed=consumed+?
 WHERE id=? AND assignment_id=? AND state='active' AND ?<=reserved-consumed`,
			billed, grantID, assignmentID, billed)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrConflict
		}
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
	if seq == contiguous+1 {
		contiguous = seq
		for {
			var exists int
			err = tx.QueryRowContext(ctx, `SELECT 1 FROM usage_batches
 WHERE assignment_id=? AND meter_epoch=? AND seq=?`, assignment, epoch, contiguous+1).Scan(&exists)
			if errors.Is(err, sql.ErrNoRows) {
				break
			}
			if err != nil {
				return err
			}
			contiguous++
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
