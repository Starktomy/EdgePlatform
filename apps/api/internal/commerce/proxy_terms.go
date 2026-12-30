package commerce

import (
	"context"
	"database/sql"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

// syncProxyTerms runs in the same transaction as an extension or its reversal.
// Original purchase refunds must also invalidate live proxy snapshots, even
// when all the affected credentials have explicit expiration dates.
func syncProxyTerms(ctx context.Context, tx *sql.Tx, order string) error {
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.id)),e.kind FROM (
 SELECT c.id FROM order_items i JOIN contracts c ON c.original_item=i.id WHERE i.order_id=UNHEX(?)
 UNION
 SELECT cc.contract_id FROM order_items i JOIN contract_changes cc ON cc.item_id=i.id
 WHERE i.order_id=UNHEX(?) AND i.action_key='renew'
 ) touched JOIN entitlements e ON e.contract_id=touched.id
 WHERE e.kind IN ('forward','subscription') ORDER BY e.id`, order, order)
	if err != nil {
		return err
	}
	type term struct{ id, kind string }
	var terms []term
	for rows.Next() {
		var t term
		if err := rows.Scan(&t.id, &t.kind); err != nil {
			rows.Close()
			return err
		}
		terms = append(terms, t)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	forward := false
	for _, t := range terms {
		if t.kind == "forward" {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_principals
 WHERE entitlement_id=UNHEX(?) AND kind='forward')`, t.id).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				continue
			}
			forward = true
			if _, err = tx.ExecContext(ctx, `UPDATE credential_versions v
 JOIN proxy_principals p ON p.id=v.principal_id AND p.id=v.credential_id
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 SET v.valid_until=IF(p.follows_contract,c.valid_until,LEAST(v.valid_until,c.valid_until))
 WHERE e.id=UNHEX(?) AND p.kind='forward'
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 AND e.state='active' AND c.state='active' AND c.valid_until IS NOT NULL`, t.id); err != nil {
				return err
			}
			continue
		}
		// A link and its identity must both still be live. Never revive an
		// old generation, a rotated link or a manually time-limited principal.
		if _, err = tx.ExecContext(ctx, `UPDATE proxy_principals p
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 JOIN subscription_tokens st ON st.principal_id=p.id AND st.project_id=p.project_id AND st.entitlement_id=p.entitlement_id
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 SET v.valid_until=IF(p.follows_contract,c.valid_until,LEAST(v.valid_until,c.valid_until)),
 st.expires_at=IF(p.follows_contract,c.valid_until,LEAST(st.expires_at,c.valid_until))
 WHERE e.id=UNHEX(?) AND p.kind='subscription'
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 AND st.revoked_at IS NULL AND st.expires_at>UTC_TIMESTAMP(6)
 AND e.state='active' AND c.state='active' AND c.valid_until IS NOT NULL`, t.id); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE proxy_group_rights r
 JOIN entitlements e ON e.id=r.entitlement_id JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 SET r.valid_until=IF(r.follows_contract,c.valid_until,LEAST(r.valid_until,c.valid_until))
 WHERE e.id=UNHEX(?) AND r.valid_until>UTC_TIMESTAMP(6)
 AND e.state='active' AND c.state='active' AND c.valid_until IS NOT NULL`, t.id); err != nil {
			return err
		}
		if err := proxycontrol.RefreshEntitlementTx(ctx, tx, t.id); err != nil {
			return err
		}
	}
	if forward {
		_, err = tx.ExecContext(ctx, "UPDATE forward_control SET revision=revision+1,ready_until=NULL WHERE id=1")
	}
	return err
}
