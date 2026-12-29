package subscription

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

// UpdateAccessPolicy changes admission limits for one subscription identity.
// New policy rows carry a new ID, which makes workers retire connections that
// were admitted under the previous limits after the signed update arrives.
func (s *Service) UpdateAccessPolicy(ctx context.Context, actor, project, key, id string,
	expected uint64, input proxycontrol.PolicyUpdate) (proxycontrol.AccountPolicy, error) {
	if !validKey(key) || !validID(actor) || !validID(project) || !validID(id) {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	normalized, err := proxycontrol.NormalizePolicy(input)
	if err != nil {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	defer tx.Rollback()
	access, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	raw, err := json.Marshal([]any{"subscription.policy.set", id, expected, normalized.MaxConnections,
		normalized.MaxDevices, normalized.RateBps, normalized.Sources})
	if err != nil {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	found, result, err := idempotency(ctx, tx, actor, project, "subscription.policy.set", key, digest)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if found {
		if len(result) != 16 {
			return proxycontrol.AccountPolicy{}, ErrConflict
		}
		policy, loadErr := proxycontrol.PolicyByIDTx(ctx, tx, id, hex.EncodeToString(result))
		if loadErr != nil {
			return proxycontrol.AccountPolicy{}, loadErr
		}
		return policy, nil
	}
	var entitlement string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(entitlement_id)) FROM proxy_principals
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND kind='subscription' FOR UPDATE`, id, project).Scan(&entitlement)
	if errors.Is(err, sql.ErrNoRows) {
		return proxycontrol.AccountPolicy{}, ErrNotFound
	}
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	current, err := proxycontrol.LatestPolicyTx(ctx, tx, id)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	revision, err := strconv.ParseUint(current.Revision, 10, 64)
	if err != nil || revision != expected {
		return proxycontrol.AccountPolicy{}, proxycontrol.ErrPolicyRevision
	}
	policy, changed, err := proxycontrol.SavePolicyTx(ctx, tx, id, normalized)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if !changed {
		return policy, nil
	}
	if err = proxycontrol.RefreshEntitlementTx(ctx, tx, entitlement); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if err = saveIdempotency(ctx, tx, actor, project, "subscription.policy.set", key, digest, encodeID(policy.ID)); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if err = recordAudit(ctx, tx, access.orgID, actor, "subscription.policy.set", encodeID(id), digest); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if err = tx.Commit(); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	return policy, nil
}
