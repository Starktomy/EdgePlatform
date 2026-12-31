package metering

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/lifecycle"

	access "edge.local/platform/contracts/gen/access/v1"
)

// AllocateGrantTx reserves one assignment's share of the current entitlement
// period. Retries reuse an open grant. Issuing after a settled return uses
// a new ID so an old receipt or snapshot cannot debit the next reservation.
func AllocateGrantTx(ctx context.Context, tx *sql.Tx, assignment, entitlement []byte, at, expires time.Time) (*access.Grant, error) {
	if len(assignment) != 16 || len(entitlement) != 16 || !expires.After(at) {
		return nil, ErrInvalid
	}
	at, expires = at.UTC(), expires.UTC()
	projectBytes, err := txProjectID(ctx, tx, entitlement)
	if err != nil {
		return nil, err
	}
	period, err := ensureQuota(ctx, tx, projectBytes, entitlement, "proxy_transfer", at)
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
	if err = reconcileOutstandingTx(ctx, tx, projectBytes, period); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,reserved,consumed,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',expires_at) DIV 1000,state,
 EXISTS(SELECT 1 FROM quota_grant_returns r WHERE r.grant_id=g.id AND r.settled_at IS NULL
 AND r.valid_until_ms=TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',g.expires_at) DIV 1000)
 FROM quota_grants g
 WHERE project_id=? AND entitlement_id=? AND period_id=? AND assignment_id=? AND principal_id IS NULL
 FOR UPDATE`, projectBytes, entitlement, period.periodID, assignment)
	if err != nil {
		return nil, err
	}
	type storedGrant struct {
		id                 []byte
		reserved, consumed uint64
		expiry             time.Time
		state              string
		pendingReturn      bool
	}
	var settled uint64
	stored := make([]storedGrant, 0, 1)
	for rows.Next() {
		var item storedGrant
		var expiryMs int64
		if err = rows.Scan(&item.id, &item.reserved, &item.consumed, &expiryMs, &item.state, &item.pendingReturn); err != nil {
			rows.Close()
			return nil, err
		}
		if item.state == "settled" {
			settled++
			continue
		}
		item.expiry = time.UnixMilli(expiryMs).UTC()
		stored = append(stored, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	if settled > 0 {
		grantID = stableID("quota/successor", string(grantID), strconv.FormatUint(settled, 10))
	}
	if len(stored) > 1 {
		return nil, ErrConflict
	}
	if len(stored) == 1 {
		item := stored[0]
		if !bytes.Equal(item.id, grantID) || item.consumed > item.reserved {
			return nil, ErrConflict
		}
		reserved, consumed, grantExpiry, state := item.reserved, item.consumed, item.expiry, item.state
		if state != "active" || consumed >= reserved || item.pendingReturn {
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
 WHERE e.project_id=? AND e.kind IN ('subscription','forward')
 AND e.state='active' AND c.state='active' AND c.valid_until>?`, projectBytes, at).Scan(&entitlementCount); err != nil {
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
	if !lifecycle.Allowed("quota_grants", "", "active") {
		return nil, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO quota_grants
 (id,project_id,entitlement_id,assignment_id,period_id,reserved,consumed,expires_at,state)
 VALUES(?,?,?,?,?,?,0,?,'active')`,
		grantID, projectBytes, entitlement, assignment, period.periodID, share, expires); err != nil {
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

func txProjectID(ctx context.Context, tx *sql.Tx, entitlement []byte) ([]byte, error) {
	var project []byte
	// AllocateGrantTx callers use READ COMMITTED write transactions. The
	// locking read serializes allocation against publication changes without
	// establishing a stale repeatable-read snapshot.
	err := tx.QueryRowContext(ctx, `SELECT project_id FROM entitlements WHERE id=? FOR UPDATE`, entitlement).Scan(&project)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(project) != 16 {
		return nil, ErrInvalid
	}
	return project, nil
}

// reconcileOutstandingTx recomputes the denormalized period counter from the
// locked grant rows. Multiple API replicas may have crashed or retried around
// allocation; using the rows as the source of truth prevents both
// oversubscription and an irrecoverable stale reservation count.
func reconcileOutstandingTx(ctx context.Context, tx *sql.Tx, project []byte, period *quotaPeriod) error {
	if err := settleReturnsTx(ctx, tx, period.periodID); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT reserved,consumed FROM quota_grants
 WHERE project_id=? AND period_id=? AND state='active' FOR UPDATE`, project, period.periodID)
	if err != nil {
		return err
	}
	var outstanding uint64
	for rows.Next() {
		var reserved, consumed uint64
		if err := rows.Scan(&reserved, &consumed); err != nil {
			rows.Close()
			return err
		}
		if consumed > reserved || outstanding > ^uint64(0)-(reserved-consumed) {
			rows.Close()
			return ErrConflict
		}
		outstanding += reserved - consumed
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if period.consumed > period.ceiling || outstanding > period.ceiling-period.consumed {
		return ErrConflict
	}
	period.outstanding = outstanding
	_, err = tx.ExecContext(ctx, `UPDATE quota_periods SET outstanding=? WHERE id=?`, outstanding, period.periodID)
	return err
}
