package machinestream

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"edge.local/platform/apps/api/internal/lifecycle"
	pb "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type probe struct {
	id, nonce, receipt []byte
	state              string
	first, executed    sql.Null[uint64]
	deadline           int64
	expired            bool
}

func loadProbe(ctx context.Context, tx *sql.Tx, c *session, job []byte) (probe, error) {
	query := `SELECT p.job_id,p.nonce,p.receipt_id,j.state,p.delivered_session_epoch,p.executed_under_epoch,
 TIMESTAMPDIFF(SECOND,'1970-01-01',j.deadline),j.deadline<=UTC_TIMESTAMP(6)
 FROM machine_probes p JOIN jobs j ON j.id=p.job_id
 WHERE p.machine_id=? AND j.org_id=?`
	args := []any{c.machine, c.org}
	if job == nil {
		query += ` AND p.received_at IS NULL AND j.state IN ('queued','running') AND j.decision IS NULL
 ORDER BY p.created_at,p.job_id LIMIT 1 FOR UPDATE`
	} else {
		query += " AND p.job_id=? FOR UPDATE"
		args = append(args, job)
	}
	var v probe
	err := tx.QueryRowContext(ctx, query, args...).Scan(&v.id, &v.nonce, &v.receipt, &v.state, &v.first, &v.executed, &v.deadline, &v.expired)
	return v, err
}

func (v *probe) move(ctx context.Context, tx *sql.Tx, states ...string) error {
	for _, next := range states {
		if !lifecycle.Allowed("jobs", v.state, next) {
			return status.Error(codes.FailedPrecondition, "invalid probe transition")
		}
		query := "UPDATE jobs SET state=?"
		if next == "committing" {
			query += ",decision='commit',decided_at=UTC_TIMESTAMP(6)"
		}
		query += " WHERE id=? AND state=?"
		if next != "completed" {
			query += " AND decision IS NULL"
		}
		res, err := tx.ExecContext(ctx, query, next, v.id, v.state)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return status.Error(codes.Aborted, "probe decision changed")
		}
		v.state = next
	}
	return nil
}

func (v *probe) expire(ctx context.Context, tx *sql.Tx) error {
	switch v.state {
	case "queued":
		return v.move(ctx, tx, "cancelled")
	case "running":
		return v.move(ctx, tx, "failed")
	default:
		return nil
	}
}

// Serialize probes per machine. A reconnect reissues the same challenge and
// retains its first dispatch epoch so a durable older receipt can still arrive.
func (s *Service) dispatch(ctx context.Context, c *session) (*pb.ControlFrame, error) {
	// Idle streams need only one nonlocking read. This is a scheduling hint.
	// Never issue a challenge until the locked transaction rechecks the lease.
	const pending = `, EXISTS(SELECT 1 FROM machine_probes p JOIN jobs j ON j.id=p.job_id
 WHERE p.machine_id=m.id AND j.org_id=m.org_id AND p.received_at IS NULL
 AND j.state IN ('queued','running') AND j.decision IS NULL)`
	var micros int64
	var found bool
	err := s.db.QueryRowContext(ctx, leaseQuery+pending+currentOwner, s.scope(c)...).Scan(&micros, &found)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errStale
	}
	if err != nil {
		return nil, err
	}
	if micros <= 0 {
		return nil, errExpired
	}
	if !found {
		return nil, nil
	}
	var out *pb.ControlFrame
	err = s.active(ctx, c, false, func(tx *sql.Tx) error {
		for range 8 {
			v, err := loadProbe(ctx, tx, c, nil)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if v.expired {
				if err := v.expire(ctx, tx); err != nil {
					return err
				}
				continue
			}
			if v.state == "queued" {
				if err := v.move(ctx, tx, "running"); err != nil {
					return err
				}
				_, err = tx.ExecContext(ctx, `UPDATE machine_probes SET delivered_session_epoch=?
 WHERE job_id=? AND delivered_session_epoch IS NULL`, c.wire.Epoch, v.id)
				if err != nil {
					return err
				}
			} else if !v.first.Valid || v.first.V == 0 || v.first.V > c.wire.Epoch {
				return status.Error(codes.FailedPrecondition, "invalid probe epoch")
			}
			if bytes.Equal(c.inFlight, v.id) {
				return nil
			}
			link := &pb.LinkProbe{JobId: v.id, Nonce: v.nonce, DeadlineUnix: v.deadline}
			out = &pb.ControlFrame{Body: &pb.ControlFrame_LinkProbe{LinkProbe: link}}
			return nil
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out != nil {
		c.inFlight = out.GetLinkProbe().JobId
	}
	return out, nil
}

func (s *Service) acknowledge(ctx context.Context, c *session, r *pb.LinkReport) (*pb.ControlFrame, error) {
	if len(r.ReceiptId) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid link receipt ID")
	}
	ack := &pb.ReceiptAck{ReceiptId: r.ReceiptId, Disposition: pb.Disposition_QUARANTINE}
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		if len(r.JobId) != 16 || len(r.Nonce) != 32 || r.ExecutedUnderEpoch == 0 || r.ExecutedUnderEpoch > c.wire.Epoch {
			return nil
		}
		v, err := loadProbe(ctx, tx, c, r.JobId)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !bytes.Equal(v.nonce, r.Nonce) {
			return nil
		}
		if v.receipt != nil {
			if v.state == "completed" && bytes.Equal(v.receipt, r.ReceiptId) && v.executed.Valid && v.executed.V == r.ExecutedUnderEpoch {
				ack.Disposition = pb.Disposition_DUPLICATE
			}
			return nil
		}
		if v.expired || v.state == "cancelled" || v.state == "failed" {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return v.expire(ctx, tx)
		}
		if v.state != "running" || !v.first.Valid || v.first.V == 0 || r.ExecutedUnderEpoch < v.first.V {
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE machine_probes p JOIN jobs j ON j.id=p.job_id
 SET p.receipt_id=?,p.executed_under_epoch=?,p.received_at=UTC_TIMESTAMP(6)
 WHERE p.job_id=? AND p.machine_id=? AND p.receipt_id IS NULL AND j.state='running'
 AND j.decision IS NULL AND j.deadline>UTC_TIMESTAMP(6)`, r.ReceiptId, r.ExecutedUnderEpoch, r.JobId, c.machine)
		var dbErr *mysql.MySQLError
		if errors.As(err, &dbErr) && dbErr.Number == 1062 { // receipt ID belongs to another job
			return nil
		}
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			ack.Disposition = pb.Disposition_SUPERSEDED
			return nil
		}
		if err := v.move(ctx, tx, "verifying", "committing", "completed"); err != nil {
			return err
		}
		ack.Disposition = pb.Disposition_STORED
		return nil
	})
	if err != nil {
		return nil, err
	}
	if ack.Disposition != pb.Disposition_QUARANTINE && bytes.Equal(c.inFlight, r.JobId) {
		c.inFlight = nil
	}
	return &pb.ControlFrame{Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}, nil
}
