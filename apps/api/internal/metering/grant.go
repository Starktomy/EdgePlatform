package metering

import (
	"context"
	"database/sql"
	"errors"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
)

// AllocateGrantTx reserves one assignment's share of the current entitlement
// period. The grant id is stable within a period, so a retried publication
// returns the same remaining allowance instead of reserving twice.
func AllocateGrantTx(ctx context.Context, tx *sql.Tx, assignment, entitlement []byte, at, expires time.Time) (*access.Grant, error) {
	if len(assignment) != 16 || len(entitlement) != 16 || !expires.After(at) {
		return nil, ErrInvalid
	}
	var projectHex string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(project_id)) FROM entitlements WHERE id=?`, entitlement).Scan(&projectHex)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	period, err := ensureQuota(ctx, tx, mustHex(projectHex), entitlement, "proxy_transfer", at)
	if err != nil {
		return nil, err
	}
	if !period.endAt.After(at) {
		return nil, nil
	}
	if expires.After(period.endAt) {
		expires = period.endAt
	}
	grantID := stableID("quota/grant", string(entitlement), string(period.periodID), string(assignment))
	var reserved, consumed uint64
	var grantExpiryMs int64
	var state string
	err = tx.QueryRowContext(ctx, `SELECT reserved,consumed,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',expires_at) DIV 1000,state FROM quota_grants
 WHERE id=? AND assignment_id=? FOR UPDATE`, grantID, assignment).Scan(&reserved, &consumed, &grantExpiryMs, &state)
	grantExpiry := time.UnixMilli(grantExpiryMs).UTC()
	if err == nil {
		if state != "active" || consumed >= reserved || !grantExpiry.After(at) {
			return nil, nil
		}
		if expires.After(grantExpiry) {
			grantExpiry = expires
			if _, err = tx.ExecContext(ctx, `UPDATE quota_grants SET expires_at=? WHERE id=? AND assignment_id=?`,
				grantExpiry, grantID, assignment); err != nil {
				return nil, err
			}
		}
		return &access.Grant{
			Id: grantID, EntitlementId: append([]byte(nil), entitlement...),
			PeriodId: period.periodID, ReservedUnits: reserved - consumed,
			ValidUntilMs: grantExpiry.UnixMilli(), PolicyRevision: 1,
		}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	var machines int64
	err = tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT pl.machine_id)
 FROM proxy_group_rights gr
 JOIN proxy_group_members gm ON gm.group_id=gr.group_id
 JOIN proxy_endpoint_placements pl ON pl.endpoint_id=gm.endpoint_id AND pl.enabled=TRUE
 WHERE gr.entitlement_id=? AND gr.valid_until>?`, entitlement, at).Scan(&machines)
	if err != nil {
		return nil, err
	}
	if machines < 1 {
		// Forward proxy accounts have a dedicated control assignment.
		machines = 1
	}
	var entitlementCount uint64
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*)
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.project_id=UNHEX(?) AND e.kind IN ('subscription','forward')
 AND e.state='active' AND c.state='active' AND c.valid_until>?`, projectHex, at).Scan(&entitlementCount); err != nil {
		return nil, err
	}
	if entitlementCount == 0 {
		entitlementCount = 1
	}
	var available uint64
	if period.ceiling > period.consumed && period.outstanding <= period.ceiling-period.consumed {
		available = period.ceiling - period.consumed - period.outstanding
	}
	share := period.ceiling / entitlementCount / uint64(machines)
	if share > available {
		share = available
	}
	if share == 0 {
		return nil, nil
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO quota_grants
 (id,project_id,entitlement_id,assignment_id,period_id,reserved,consumed,expires_at,state)
 VALUES(?,?,?,?,?,?,0,?,'active')`,
		grantID, mustHex(projectHex), entitlement, assignment, period.periodID, share, expires); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE quota_periods SET outstanding=outstanding+? WHERE id=?`, share, period.periodID); err != nil {
		return nil, err
	}
	return &access.Grant{
		Id: grantID, EntitlementId: append([]byte(nil), entitlement...),
		PeriodId: period.periodID, ReservedUnits: share,
		ValidUntilMs: expires.UnixMilli(), PolicyRevision: 1,
	}, nil
}
