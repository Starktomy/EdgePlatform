package proxycontrol

import (
	"context"
	"database/sql"
	"errors"
)

var ErrRevisionExhausted = errors.New("proxy revision exhausted")

// Refresh only existing releases. The initial publication remains an explicit
// staff operation, even when billing or access changes arrive first.
// RefreshGroupTx also covers withdrawing the last entitlement from a group.
func RefreshGroupTx(ctx context.Context, tx *sql.Tx, id string) error {
	return refreshMatching(ctx, tx, " WHERE gm.group_id=UNHEX(?)", id)
}

func RefreshEntitlementTx(ctx context.Context, tx *sql.Tx, id string) error {
	return refreshMatching(ctx, tx, " JOIN proxy_group_rights gr ON gr.group_id=gm.group_id WHERE gr.entitlement_id=UNHEX(?)", id)
}

func refreshMatching(ctx context.Context, tx *sql.Tx, scope, id string) error {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sc.machine_id
 FROM singbox_controls sc
 JOIN proxy_endpoint_placements pl ON pl.machine_id=sc.machine_id AND pl.enabled=TRUE
 JOIN proxy_group_members gm ON gm.endpoint_id=pl.endpoint_id
`+scope+` ORDER BY sc.machine_id FOR UPDATE`, id)
	if err != nil {
		return err
	}
	var machines [][]byte
	for rows.Next() {
		var machine []byte
		if err := rows.Scan(&machine); err != nil {
			rows.Close()
			return err
		}
		machines = append(machines, append([]byte(nil), machine...))
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, machine := range machines {
		if err := RefreshSubscriptionMachineTx(ctx, tx, machine); err != nil {
			return err
		}
	}
	return nil
}

func RefreshSubscriptionMachineTx(ctx context.Context, tx *sql.Tx, machine []byte) error {
	var revision uint64
	if err := tx.QueryRowContext(ctx, `SELECT revision FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, machine).Scan(&revision); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if revision == ^uint64(0) {
		return ErrRevisionExhausted
	}
	revision++
	if _, err := tx.ExecContext(ctx, `UPDATE singbox_controls SET revision=?,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=?`, revision, machine); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE assignments
 SET desired_rev=?,state=IF(active_rev=0,'preparing',IF(state='failed','preparing','degraded'))
 WHERE id=? AND machine_id=? AND module=4 AND retired_at IS NULL`, revision, machine, machine); err != nil {
		return err
	}
	return nil
}
