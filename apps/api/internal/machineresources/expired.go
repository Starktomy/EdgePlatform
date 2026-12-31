package machineresources

import (
	"context"
	"database/sql"
)

// ReapStoppedProxy releases listeners after a machine stops its final
// subscription inbound. A deleted control cannot invalidate a signed
// snapshot already held by a worker. Check every release, since an earlier
// snapshot may have a longer TTL than the last one.
func ReapStoppedProxy(ctx context.Context, tx *sql.Tx, machine []byte) error {
	if len(machine) != 16 {
		return ErrConflict
	}
	// Take the same machine lock as Reserve, even when a caller has
	// already acquired it as part of recording the network inventory.
	var locked int
	if err := tx.QueryRowContext(ctx, "SELECT 1 FROM machines WHERE id=? FOR UPDATE", machine).Scan(&locked); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE c FROM listener_claims c
 JOIN assignments a ON a.id=c.assignment_id AND a.machine_id=c.machine_id
 WHERE c.machine_id=? AND a.id=a.machine_id AND a.resource_id=a.machine_id AND a.module=4
 AND NOT EXISTS(SELECT 1 FROM singbox_controls sc WHERE sc.machine_id=a.machine_id)
 AND NOT EXISTS(SELECT 1 FROM forward_control fc WHERE fc.machine_id=a.machine_id)
 AND NOT EXISTS(SELECT 1 FROM proxy_endpoint_placements p WHERE p.machine_id=a.machine_id AND p.enabled)
 AND NOT EXISTS(SELECT 1 FROM singbox_releases r WHERE r.machine_id=a.machine_id AND r.expires_at>UTC_TIMESTAMP(6))
 AND NOT EXISTS(SELECT 1 FROM forward_releases f WHERE f.machine_id=a.machine_id AND f.expires_at>UTC_TIMESTAMP(6))`, machine)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	// Port locks are shared across all addresses on a given socket. Keep
	// them if a CDN, routing or another assignment still has a claim.
	_, err = tx.ExecContext(ctx, `DELETE l FROM port_locks l
 LEFT JOIN listener_claims c ON c.machine_id=l.machine_id AND c.netns_id=l.netns_id
 AND c.transport=l.transport AND c.port=l.port
 WHERE l.machine_id=? AND c.id IS NULL`, machine)
	return err
}
