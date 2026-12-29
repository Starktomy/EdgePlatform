package provision

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

// Operators can locate a subscription by its published identifiers without
// access to account profiles, email addresses, tokens or billing records.
type SubscriptionGrant struct {
	ID             string    `json:"id"`
	ProjectID      string    `json:"project_id"`
	OrganizationID string    `json:"organization_id"`
	Product        string    `json:"product"`
	ValidUntil     time.Time `json:"valid_until"`
}

func (s *Service) SubscriptionGrants(ctx context.Context, actor, search, after string, limit int) ([]SubscriptionGrant, error) {
	if search != "" && !validID(search) {
		return nil, ErrInvalid
	}
	tx, err := s.staffPage(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(e.id)),LOWER(HEX(e.project_id)),LOWER(HEX(p.org_id)),product.name,c.valid_until
 FROM entitlements e JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN projects p ON p.id=e.project_id JOIN plan_versions v ON v.id=e.plan_version
 JOIN products product ON product.id=v.product_id
 WHERE e.kind='subscription' AND e.state='active' AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)
 AND (?='' OR e.id=UNHEX(?) OR e.project_id=UNHEX(?) OR p.org_id=UNHEX(?))
 AND (?='' OR e.id>UNHEX(?)) ORDER BY e.id LIMIT ?`, search, search, search, search, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SubscriptionGrant, 0, limit+1)
	for rows.Next() {
		var grant SubscriptionGrant
		if err = rows.Scan(&grant.ID, &grant.ProjectID, &grant.OrganizationID, &grant.Product, &grant.ValidUntil); err != nil {
			return nil, err
		}
		out = append(out, grant)
	}
	return out, rows.Err()
}

func (s *Service) GroupRights(ctx context.Context, actor, entitlement, after string, limit int) ([]GroupRightRecord, error) {
	if !validID(entitlement) {
		return nil, ErrInvalid
	}
	tx, err := s.staffPage(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(r.id)),LOWER(HEX(r.group_id)),LEAST(r.valid_until,c.valid_until),r.follows_contract
 FROM proxy_group_rights r JOIN entitlements e ON e.id=r.entitlement_id
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE e.id=UNHEX(?) AND e.kind='subscription' AND e.state='active' AND c.state='active'
 AND c.valid_until>UTC_TIMESTAMP(6) AND r.valid_until>UTC_TIMESTAMP(6)
 AND (?='' OR r.id>UNHEX(?)) ORDER BY r.id LIMIT ?`, entitlement, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GroupRightRecord, 0, limit+1)
	for rows.Next() {
		r := GroupRightRecord{EntitlementID: entitlement}
		if err = rows.Scan(&r.ID, &r.GroupID, &r.ValidUntil, &r.FollowsContract); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// A replacement grant gets its own ID. A retry must never withdraw a newer
// grant or affect another group covering the same endpoint.
func (s *Service) RevokeRight(ctx context.Context, actor, key, entitlement, right string) (string, error) {
	if !validID(right) || !validID(entitlement) {
		return "", ErrInvalid
	}
	return s.writeResource(ctx, actor, key, "proxy.entitlement.revoke", []string{entitlement, right}, func(tx *sql.Tx) (string, error) {
		var exists int
		err := tx.QueryRowContext(ctx, "SELECT 1 FROM entitlements WHERE id=UNHEX(?) AND kind='subscription' FOR UPDATE", entitlement).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		var group string
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(group_id)) FROM proxy_group_rights
 WHERE entitlement_id=UNHEX(?) AND id=UNHEX(?) FOR UPDATE`, entitlement, right).Scan(&group)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_group_rights WHERE id=UNHEX(?) AND entitlement_id=UNHEX(?)", right, entitlement); err != nil {
			return "", err
		}
		return right, changeGroupAccess(ctx, tx, entitlement, group)
	})
}

// A group change is not a credential rotation. Keep the membership version
// and every affected desired revision in the same transaction as the grant.
func changeGroupAccess(ctx context.Context, tx *sql.Tx, entitlement, group string) error {
	if _, err := tx.ExecContext(ctx, "UPDATE entitlements SET revision=revision+1 WHERE id=UNHEX(?)", entitlement); err != nil {
		return err
	}
	return proxycontrol.RefreshGroupTx(ctx, tx, group)
}
