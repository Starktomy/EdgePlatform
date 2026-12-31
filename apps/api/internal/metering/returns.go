package metering

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"

	control "edge.local/platform/contracts/gen/control/v1"
)

// Return evidence is immutable and travels after the last usage batch. Expiry
// alone does not prove that a disconnected worker has no unreported traffic.
func recordReturns(ctx context.Context, tx *sql.Tx, batch *control.UsageBatch, reports []*control.GrantReturn) error {
	seen := make(map[string]bool, len(reports))
	for _, r := range reports {
		if r == nil || len(r.GrantId) != 16 || len(r.PeriodId) != 16 || len(r.EntitlementId) != 16 ||
			r.ValidUntilMs <= 0 || r.ValidUntilMs > batch.ToUnixMs || r.RemainingUnits == 0 || seen[string(r.GrantId)] {
			return ErrInvalid
		}
		seen[string(r.GrantId)] = true
	}
	// Allocations and consumption take period locks before grant locks.
	sort.Slice(reports, func(i, j int) bool {
		return bytes.Compare(reports[i].PeriodId, reports[j].PeriodId) < 0
	})
	var current *quotaPeriod
	var project []byte
	for _, r := range reports {
		if current == nil || !bytes.Equal(current.periodID, r.PeriodId) {
			if current != nil {
				if err := reconcileOutstandingTx(ctx, tx, project, current); err != nil {
					return err
				}
			}
			current = &quotaPeriod{periodID: r.PeriodId}
			err := tx.QueryRowContext(ctx, `SELECT project_id,ceiling,consumed FROM quota_periods
 WHERE id=? AND metric='proxy_transfer' FOR UPDATE`, r.PeriodId).Scan(&project, &current.ceiling, &current.consumed)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalid
			}
			if err != nil {
				return err
			}
		}
		var expiry time.Time
		var remaining uint64
		var state string
		err := tx.QueryRowContext(ctx, `SELECT expires_at,reserved-consumed,state FROM quota_grants
 WHERE id=? AND assignment_id=? AND period_id=? AND entitlement_id=? AND project_id=? FOR UPDATE`,
			r.GrantId, batch.AssignmentId, r.PeriodId, r.EntitlementId, project).Scan(&expiry, &remaining, &state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		// A publication can renew a grant while its previous expiry report
		// is queued on the node. That report cannot end the new lease.
		if expiry.UnixMilli() > r.ValidUntilMs || state == "settled" {
			continue
		}
		if state != "active" || expiry.UnixMilli() != r.ValidUntilMs || r.RemainingUnits > remaining {
			return ErrInvalid
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO quota_grant_returns
 (grant_id,valid_until_ms,assignment_id,batch_id,remaining_units) VALUES(?,?,?,?,?)
 ON DUPLICATE KEY UPDATE grant_id=grant_id`, r.GrantId, r.ValidUntilMs, batch.AssignmentId, batch.BatchId, r.RemainingUnits)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			var previous uint64
			if err := tx.QueryRowContext(ctx, `SELECT remaining_units FROM quota_grant_returns
 WHERE grant_id=? AND valid_until_ms=?`, r.GrantId, r.ValidUntilMs).Scan(&previous); err != nil {
				return err
			}
			if previous != r.RemainingUnits {
				return ErrConflict
			}
		}
	}
	if current != nil {
		return reconcileOutstandingTx(ctx, tx, project, current)
	}
	return nil
}

// The caller holds the period row lock and recomputes its outstanding
// balance in this transaction. Late usage can close a gap on another API
// replica. The next allocation reevaluates any still-pending proof.
func settleReturnsTx(ctx context.Context, tx *sql.Tx, periodID []byte) error {
	if !lifecycle.Allowed("quota_grants", "active", "settled") {
		return ErrConflict
	}
	// Empty grants have no return record. Require the entire billed amount
	// to be supported by immutable batches and every contributing epoch to
	// have advanced past the last debit. Expiry alone never releases a unit.
	if _, err := tx.ExecContext(ctx, `UPDATE quota_grants g SET g.state='settled'
 WHERE g.period_id=? AND g.state='active' AND g.expires_at<=UTC_TIMESTAMP(6)
 AND g.reserved>0 AND g.consumed=g.reserved
 AND g.consumed=(
 SELECT IF(MIN(COALESCE(c.contiguous_seq>=b.seq,FALSE))=1,SUM(l.billed_units),NULL)
 FROM usage_lines l JOIN usage_batches b ON b.id=l.batch_id AND b.assignment_id=l.assignment_id
 LEFT JOIN meter_checkpoints c ON c.assignment_id=b.assignment_id AND c.meter_epoch=b.meter_epoch
 WHERE l.grant_id=g.id AND l.assignment_id=g.assignment_id AND l.period_id=g.period_id)`, periodID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE quota_grants g
 JOIN quota_grant_returns r ON r.grant_id=g.id AND r.assignment_id=g.assignment_id
  AND r.valid_until_ms=TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',g.expires_at) DIV 1000
 JOIN usage_batches b ON b.id=r.batch_id AND b.assignment_id=r.assignment_id
 JOIN meter_checkpoints c ON c.assignment_id=b.assignment_id AND c.meter_epoch=b.meter_epoch
 SET g.state='settled', r.settled_at=UTC_TIMESTAMP(6)
 WHERE g.period_id=? AND g.state='active' AND g.expires_at<=UTC_TIMESTAMP(6)
 AND r.settled_at IS NULL AND c.contiguous_seq>=b.seq AND r.remaining_units=g.reserved-g.consumed`, periodID)
	return err
}
