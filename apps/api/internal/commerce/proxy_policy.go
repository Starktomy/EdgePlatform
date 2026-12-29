package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

// UpdateForwardPolicy tightens admission for one of the project's forward
// accounts. The revision precondition and idempotency lookup precede a new
// immutable policy row so the desired proxy revision changes exactly once.
func (s *Service) UpdateForwardPolicy(ctx context.Context, actor, project, key, principal string,
	expected uint64, input proxycontrol.PolicyUpdate) (proxycontrol.AccountPolicy, error) {
	if !validID(principal) || !validKey(key) {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	normalized, err := proxycontrol.NormalizePolicy(input)
	if err != nil {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	tx, org, err := s.forwardProject(ctx, actor, project, true)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	defer tx.Rollback()
	raw, err := json.Marshal([]any{"forward.policy.set", principal, expected, normalized.MaxConnections,
		normalized.MaxDevices, normalized.RateBps, normalized.Sources})
	if err != nil {
		return proxycontrol.AccountPolicy{}, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	var prior, result []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='forward.policy.set' AND client_key=? FOR UPDATE`,
		actor, project, key).Scan(&prior, &result)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || len(result) != 16 {
			return proxycontrol.AccountPolicy{}, ErrConflict
		}
		policy, loadErr := proxycontrol.PolicyByIDTx(ctx, tx, principal, hex.EncodeToString(result))
		if loadErr != nil {
			return proxycontrol.AccountPolicy{}, loadErr
		}
		return policy, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return proxycontrol.AccountPolicy{}, err
	}
	var found int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM proxy_principals
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND kind='forward' FOR UPDATE`, principal, project).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return proxycontrol.AccountPolicy{}, ErrNotFound
	}
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	current, err := proxycontrol.LatestPolicyTx(ctx, tx, principal)
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	revision, err := strconv.ParseUint(current.Revision, 10, 64)
	if err != nil || revision != expected {
		return proxycontrol.AccountPolicy{}, proxycontrol.ErrPolicyRevision
	}
	policy, changed, err := proxycontrol.SavePolicyTx(ctx, tx, principal, normalized)
	if errors.Is(err, proxycontrol.ErrRevisionExhausted) {
		return proxycontrol.AccountPolicy{}, ErrConflict
	}
	if err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if !changed {
		return policy, nil
	}
	if _, err = tx.ExecContext(ctx, "UPDATE forward_control SET revision=revision+1,ready_until=NULL WHERE id=1"); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if result, err = hex.DecodeString(policy.ID); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'forward.policy.set',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		newID(), actor, project, key, digest[:], result); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(?),?,'forward.policy.set',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), org, actor, principal, auditRequestID(ctx), digest[:]); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	if err = tx.Commit(); err != nil {
		return proxycontrol.AccountPolicy{}, err
	}
	return policy, nil
}
