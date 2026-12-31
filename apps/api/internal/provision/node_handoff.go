package provision

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	access "edge.local/platform/contracts/gen/access/v1"
)

// The current grant may reserve a customer's entire period on the source.
// Do not double-issue or rewrite that signed balance. The operator can opt
// into a maintenance window to wait for the normal usage and return proofs.
func beginQuotaHandoff(ctx context.Context, tx *sql.Tx, n lockedNode, x NodeMigration, prepared uint64) error {
	if err := verifyNodeReceipt(ctx, tx, n, x.Target, prepared); err != nil {
		return err
	}
	if err := checkNodeMinimum(ctx, tx, n, x.Target); err != nil {
		return err
	}
	missing, err := missingNodeGrants(ctx, tx, n.EndpointID, x.Target)
	if err != nil {
		return err
	}
	if !missing {
		return ruleError("node_handoff_unneeded", "目标已具备所需的凭据和额度，无需中断原机续签", ErrConflict)
	}
	// A missing target binding may reflect expired credentials, depleted
	// quota or an unrelated machine holding the grant. Interrupt the source
	// only if it is serving the balances that the target still needs.
	if err = verifyNodeReceipt(ctx, tx, n, x.Source, 1); err != nil {
		if errors.Is(err, ErrConflict) {
			return ruleError("node_handoff_source_unavailable", "原机无有效回执，请先核对当前部署和额度状态", ErrConflict)
		}
		return err
	}
	var unavailable bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(`+eligibleNodeSubscribers+`
 AND NOT EXISTS(`+activeNodeGrant+` AND b.assignment_id IN (UNHEX(?),UNHEX(?)) AND b.endpoint_id=gm.endpoint_id))`,
		n.EndpointID, SubscriptionRealmID, x.Source, x.Target).Scan(&unavailable)
	if err != nil {
		return err
	}
	if unavailable {
		return ruleError("node_handoff_balance_missing", "目标缺少的额度未在原机生效，请先核对授权和剩余额度", ErrConflict)
	}
	var shared bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_group_members gm
 JOIN proxy_group_rights r ON gm.group_id=r.group_id AND r.valid_until>UTC_TIMESTAMP(6)
 JOIN proxy_group_rights rx ON r.entitlement_id=rx.entitlement_id AND rx.valid_until>UTC_TIMESTAMP(6)
 JOIN proxy_group_members gx ON rx.group_id=gx.group_id AND gx.endpoint_id<>gm.endpoint_id
 JOIN proxy_endpoint_placements px ON px.endpoint_id=gx.endpoint_id AND px.enabled
 WHERE gm.endpoint_id=UNHEX(?) AND px.machine_id=UNHEX(?))`, n.EndpointID, x.Source).Scan(&shared)
	if err != nil {
		return err
	}
	if shared {
		return ruleError("node_quota_shared", "原机有其他入口共享同一权益，不能自动交接这份额度", ErrConflict)
	}
	_, err = tx.ExecContext(ctx, `UPDATE proxy_node_migrations SET quota_handoff_at=UTC_TIMESTAMP(6) WHERE node_id=UNHEX(?)`, n.ID)
	return err
}

// Suppress renewal at the next normal refresh only. Current signed leases
// expire on their existing schedule. All unrelated listeners are retained.
func applyQuotaHandoff(ctx context.Context, tx *sql.Tx, machine []byte, bindings []*access.Binding) ([]*access.Binding, error) {
	if len(bindings) == 0 {
		return bindings, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT endpoint_id FROM proxy_node_migrations WHERE source_machine_id=? AND quota_handoff_at IS NOT NULL AND switched_at IS NULL`, machine)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	moving := map[string]bool{}
	for rows.Next() {
		var endpoint []byte
		if err = rows.Scan(&endpoint); err != nil {
			return nil, err
		}
		moving[string(endpoint)] = true
	}
	if err = rows.Err(); err != nil || len(moving) == 0 {
		return bindings, err
	}
	// If a concurrent group edit introduced a second placement for this
	// entitlement, keep serving it and wait for an operator to reconcile.
	shared := map[string]bool{}
	for _, b := range bindings {
		for _, id := range b.EndpointIds {
			if !moving[string(id)] {
				shared[string(b.EntitlementId)] = true
			}
		}
	}
	return slices.DeleteFunc(bindings, func(b *access.Binding) bool { return !shared[string(b.EntitlementId)] }), nil
}

func (s *Service) retryTarget(ctx context.Context, tx *sql.Tx, n lockedNode, x NodeMigration) error {
	var ttl uint32
	err := tx.QueryRowContext(ctx, `SELECT ttl_seconds FROM singbox_controls WHERE machine_id=UNHEX(?) FOR UPDATE`, x.Target).Scan(&ttl)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if err = advanceNodeRights(ctx, tx, n.EndpointID); err != nil {
		return err
	}
	revision, err := s.publishMachineTx(ctx, tx, mustDecode(x.Target), ttl)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE proxy_node_migrations SET prepared_revision=? WHERE node_id=UNHEX(?)", revision, n.ID)
	return err
}
