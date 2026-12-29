package cdn

import (
	"context"
	"database/sql"
	"encoding/json"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

const (
	maxPendingPrefetchJobs  = 16
	maxPendingPrefetchPaths = 512
)

func checkPrefetchCapacityTx(ctx context.Context, tx *sql.Tx, siteID string, additional int) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.paths FROM cache_jobs c JOIN jobs j ON j.id=c.job_id
 WHERE c.site_id=UNHEX(?) AND c.action_key='prefetch' AND j.state IN ('queued','running')
 AND c.deadline>UTC_TIMESTAMP(6) FOR UPDATE`, siteID)
	if err != nil {
		return err
	}
	defer rows.Close()
	count, paths := 0, 0
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var values []string
		if json.Unmarshal(raw, &values) != nil || len(values) == 0 {
			return ErrInvalid
		}
		count++
		paths += len(values)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count >= maxPendingPrefetchJobs || paths+additional > maxPendingPrefetchPaths {
		return ErrConflict
	}
	return nil
}

// compilePrefetchesTx binds the still-running jobs to the immutable snapshot.
// A worker executes these requests before it can acknowledge the revision.
func compilePrefetchesTx(ctx context.Context, tx *sql.Tx, machine []byte, site *artifact.Site) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.job_id,c.generation,c.paths,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01',c.deadline) DIV 1000
 FROM cache_jobs c JOIN jobs j ON j.id=c.job_id
 WHERE c.site_id=? AND c.action_key='prefetch' AND j.state IN ('queued','running')
 AND (j.state='queued' OR EXISTS(SELECT 1 FROM cache_job_targets t
 JOIN assignments a ON a.id=t.assignment_id WHERE t.job_id=c.job_id AND t.state='running'
 AND a.machine_id=? AND a.retired_at IS NULL))
 AND c.deadline>UTC_TIMESTAMP(6) ORDER BY c.generation`, site.Id, machine)
	if err != nil {
		return err
	}
	defer rows.Close()
	site.Prefetches = nil
	pathCount := 0
	for rows.Next() {
		if len(site.Prefetches) >= maxPendingPrefetchJobs {
			return ErrConflict
		}
		var rawID, rawPaths []byte
		var generation uint64
		var deadlineMillis int64
		if err := rows.Scan(&rawID, &generation, &rawPaths, &deadlineMillis); err != nil {
			return err
		}
		if len(rawID) != 16 || generation == 0 || deadlineMillis <= 0 {
			return ErrInvalid
		}
		var paths []string
		if json.Unmarshal(rawPaths, &paths) != nil || len(paths) == 0 {
			return ErrInvalid
		}
		pathCount += len(paths)
		if pathCount > maxPendingPrefetchPaths {
			return ErrConflict
		}
		normalized, normalizeErr := normalizePrefetchPaths(paths)
		if normalizeErr != nil || len(normalized) != len(paths) {
			return ErrInvalid
		}
		site.Prefetches = append(site.Prefetches, &artifact.PrefetchRule{
			JobId: rawID, Generation: generation, Paths: normalized, DeadlineUnixMs: deadlineMillis,
		})
	}
	return rows.Err()
}
