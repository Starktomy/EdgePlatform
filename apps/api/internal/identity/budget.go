package identity

import (
	"context"
	"database/sql"
	"log"
	"time"
)

// reserve serializes a short-lived per-address budget across all writers.
// Commit the reservation independently of the login result or SMTP delivery.
// Do not store raw email addresses or hold database locks during bcrypt.
func (s *Service) reserve(ctx context.Context, action, email string, limit int) error {
	if len(s.key) < 32 {
		return errConfig
	}
	bucket := s.mac("auth-budget-v1", action, email)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_request_budgets(bucket,attempts,expires_at)
 VALUES(?,1,UTC_TIMESTAMP(6)+INTERVAL 60 SECOND)
 ON DUPLICATE KEY UPDATE attempts=IF(expires_at<=UTC_TIMESTAMP(6),1,LEAST(attempts+1,?)),
 expires_at=IF(expires_at<=UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 60 SECOND,expires_at)`, bucket, limit+1)
	if err != nil {
		return err
	}
	var used int
	if err = tx.QueryRowContext(ctx, "SELECT attempts FROM auth_request_budgets WHERE bucket=?", bucket).Scan(&used); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if used > limit {
		return ErrThrottled
	}
	return nil
}

// RunBudgetCleanup bounds retention for addresses seen only once. Logical
// expiration does not depend on this job running on any particular replica.
func (s *Service) RunBudgetCleanup(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err := s.db.ExecContext(call, "DELETE FROM auth_request_budgets WHERE expires_at<=UTC_TIMESTAMP(6) ORDER BY expires_at,bucket LIMIT 2048")
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Printf("Authentication budget cleanup delayed (%T)", err)
			}
		}
	}
}
