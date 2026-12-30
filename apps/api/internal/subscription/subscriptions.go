package subscription

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

func encodeID(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}

// CreateSubscription creates one active subscription identity for an active
// subscription entitlement. The token is returned once and stored only as a
// SHA-256 digest. A retried idempotency key cannot reveal the token again.
func (s *Service) CreateSubscription(ctx context.Context, actor, project, key string, input CreateInput) (Issued, error) {
	if !validKey(key) || !validID(actor) || !validID(project) || !validID(input.EntitlementID) ||
		!validName(input.Name) || !validFormat(input.Format) {
		return Issued{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return Issued{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return Issued{}, err
	}
	until, err := contractUntil(ctx, tx, input.EntitlementID, project, true)
	if err != nil {
		return Issued{}, err
	}
	nowMs, err := dbNowMs(ctx, tx)
	if err != nil {
		return Issued{}, err
	}
	expiryMs := until
	if input.ExpiresAt != nil {
		expiryMs = input.ExpiresAt.UnixMilli()
		if expiryMs <= nowMs || expiryMs > until {
			return Issued{}, ErrInvalid
		}
	}
	expiryText := strconv.FormatInt(expiryMs, 10)
	digest := sha256.Sum256([]byte("subscription.create|" + input.EntitlementID + "|" +
		input.Name + "|" + input.Format + "|" + expiryText))
	found, _, err := idempotency(ctx, tx, actor, project, "subscription.create", key, digest)
	if err != nil {
		return Issued{}, err
	}
	if found {
		// The secret is never persisted in plaintext, so a replay cannot return
		// it again. Refuse the replay instead of silently rotating the link.
		return Issued{}, ErrConflict
	}
	var active int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM proxy_principals p
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE p.project_id=UNHEX(?) AND p.entitlement_id=UNHEX(?) AND p.kind='subscription'
 AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 AND e.state='active' AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)`, project, input.EntitlementID).Scan(&active)
	if err != nil {
		return Issued{}, err
	}
	if active != 0 {
		return Issued{}, ErrConflict
	}
	if err := s.ensureRealm(ctx, tx); err != nil {
		return Issued{}, err
	}
	principal, err := newID()
	if err != nil {
		return Issued{}, err
	}
	token, digestToken, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_principals
 (id,project_id,entitlement_id,kind,realm_id,login_key,policy,label,format_key,follows_contract)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'subscription',UNHEX(?),NULL,'{}',?,?,?)`,
		principal, project, input.EntitlementID, SubscriptionRealmID, input.Name, input.Format, input.ExpiresAt == nil)
	if err != nil {
		if isDuplicate(err) {
			return Issued{}, ErrConflict
		}
		return Issued{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO credential_versions
 (credential_id,generation,principal_id,material_ref,valid_until)
 VALUES(UNHEX(?),1,UNHEX(?),?,?)`, principal, principal, []byte("singbox-derived-v1"), time.UnixMilli(expiryMs).UTC())
	if err != nil {
		return Issued{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO subscription_tokens
 (digest,principal_id,project_id,entitlement_id,kind,expires_at)
 VALUES(?,UNHEX(?),UNHEX(?),UNHEX(?),'subscription',?)`,
		digestToken[:], principal, project, input.EntitlementID, time.UnixMilli(expiryMs).UTC())
	if err != nil {
		if isDuplicate(err) {
			return Issued{}, ErrConflict
		}
		return Issued{}, err
	}
	if err := proxycontrol.RefreshEntitlementTx(ctx, tx, input.EntitlementID); err != nil {
		return Issued{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, project, "subscription.create", key, digest, encodeID(principal)); err != nil {
		return Issued{}, err
	}
	actionDigest := sha256.Sum256([]byte("subscription.create|" + input.EntitlementID + "|" + input.Name))
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "subscription.create", encodeID(principal), actionDigest); err != nil {
		return Issued{}, err
	}
	if err := tx.Commit(); err != nil {
		return Issued{}, err
	}
	return Issued{ID: principal, Value: token, ExpiresAt: formatMillis(expiryMs)}, nil
}

func (s *Service) loadSubscriptionStatus(ctx context.Context, tx *sql.Tx, id, project string) (Subscription, error) {
	var item Subscription
	var entitlement string
	var entitlementState, contractState string
	var contractActive bool
	err := tx.QueryRowContext(ctx, `SELECT p.label,p.format_key,LOWER(HEX(p.entitlement_id)),
 e.state,c.state,c.valid_until>UTC_TIMESTAMP(6),p.follows_contract
 FROM proxy_principals p
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind='subscription'
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE p.id=UNHEX(?) AND p.project_id=UNHEX(?) AND p.kind='subscription'`, id, project).
		Scan(&item.Name, &item.Format, &entitlement, &entitlementState, &contractState, &contractActive, &item.FollowsContract)
	if errors.Is(err, sql.ErrNoRows) {
		return Subscription{}, ErrNotFound
	}
	if err != nil {
		return Subscription{}, err
	}
	item.ID = id
	var generation uint64
	var credentialActive, credentialRevoked bool
	err = tx.QueryRowContext(ctx, `SELECT generation,
 valid_until>UTC_TIMESTAMP(6),revoked_at IS NOT NULL
 FROM credential_versions WHERE principal_id=UNHEX(?) AND credential_id=UNHEX(?) ORDER BY generation DESC LIMIT 1`, id, id).
		Scan(&generation, &credentialActive, &credentialRevoked)
	if errors.Is(err, sql.ErrNoRows) {
		return item, nil
	}
	if err != nil {
		return Subscription{}, err
	}
	item.CredentialGeneration = strconv.FormatUint(generation, 10)
	var tokenExpiryMs int64
	var tokenActive, tokenRevoked bool
	err = tx.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(MICROSECOND,
 '1970-01-01 00:00:00',expires_at) DIV 1000, expires_at>UTC_TIMESTAMP(6),revoked_at IS NOT NULL
 FROM subscription_tokens WHERE principal_id=UNHEX(?)
 ORDER BY (revoked_at IS NULL) DESC, expires_at DESC, digest DESC LIMIT 1`, id).
		Scan(&tokenExpiryMs, &tokenActive, &tokenRevoked)
	hasToken := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Subscription{}, err
	}
	if hasToken {
		item.ExpiresAt = formatMillis(tokenExpiryMs)
	}
	switch {
	case credentialRevoked || tokenRevoked:
		item.State = "revoked"
	case !hasToken || generation == 0:
		item.State = "pending"
	case entitlementState != "active" || contractState != "active":
		item.State = "pending"
	case !contractActive || !credentialActive || !tokenActive:
		item.State = "expired"
	default:
		item.State = "active"
	}
	endpoints, err := s.readyEndpoints(ctx, tx, entitlement)
	if err != nil {
		return Subscription{}, err
	}
	item.ReadyEndpoints = len(endpoints)
	item.AccessPolicy, err = proxycontrol.LatestPolicyTx(ctx, tx, id)
	if err != nil {
		return Subscription{}, err
	}
	return item, nil
}

func (s *Service) SubscriptionsPage(ctx context.Context, actor, project, after string, limit int) ([]Subscription, error) {
	if !validID(actor) || !validID(project) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := authorizeProject(ctx, tx, actor, project, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)) FROM proxy_principals
 WHERE project_id=UNHEX(?) AND kind='subscription'
 AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, project, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]Subscription, 0, len(ids))
	for _, id := range ids {
		item, err := s.loadSubscriptionStatus(ctx, tx, id, project)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (s *Service) RotateSubscription(ctx context.Context, actor, project, key, id string, rotateIdentity bool) (Issued, error) {
	if !validKey(key) || !validID(actor) || !validID(project) || !validID(id) {
		return Issued{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return Issued{}, err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return Issued{}, err
	}
	var entitlement string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(entitlement_id)) FROM proxy_principals
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND kind='subscription' FOR UPDATE`, id, project).Scan(&entitlement)
	if errors.Is(err, sql.ErrNoRows) {
		return Issued{}, ErrNotFound
	}
	if err != nil {
		return Issued{}, err
	}
	until, err := contractUntil(ctx, tx, entitlement, project, true)
	if err != nil {
		return Issued{}, err
	}
	digest := sha256.Sum256([]byte("subscription.rotate|" + id + "|" + strconv.FormatBool(rotateIdentity)))
	found, _, err := idempotency(ctx, tx, actor, project, "subscription.rotate", key, digest)
	if err != nil {
		return Issued{}, err
	}
	if found {
		return Issued{}, ErrConflict
	}
	var generation uint64
	var credUntilMs int64
	var credActive, credRevoked bool
	err = tx.QueryRowContext(ctx, `SELECT generation,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',valid_until) DIV 1000,
 valid_until>UTC_TIMESTAMP(6),revoked_at IS NOT NULL
 FROM credential_versions WHERE principal_id=UNHEX(?) AND credential_id=UNHEX(?) ORDER BY generation DESC LIMIT 1 FOR UPDATE`, id, id).
		Scan(&generation, &credUntilMs, &credActive, &credRevoked)
	if errors.Is(err, sql.ErrNoRows) || credRevoked {
		return Issued{}, ErrNotFound
	}
	if err != nil {
		return Issued{}, err
	}
	if !credActive {
		return Issued{}, ErrExpired
	}
	var tokenExpiryMs int64
	var tokenActive bool
	err = tx.QueryRowContext(ctx, `SELECT TIMESTAMPDIFF(MICROSECOND,
 '1970-01-01 00:00:00',expires_at) DIV 1000, expires_at>UTC_TIMESTAMP(6)
 FROM subscription_tokens WHERE principal_id=UNHEX(?) AND revoked_at IS NULL FOR UPDATE`, id).
		Scan(&tokenExpiryMs, &tokenActive)
	if errors.Is(err, sql.ErrNoRows) {
		return Issued{}, ErrConflict
	}
	if err != nil {
		return Issued{}, err
	}
	if !tokenActive {
		return Issued{}, ErrExpired
	}
	credUntilMs = min(credUntilMs, until)
	tokenExpiryMs = min(tokenExpiryMs, until)
	if _, err := tx.ExecContext(ctx, `UPDATE subscription_tokens SET revoked_at=UTC_TIMESTAMP(6)
 WHERE principal_id=UNHEX(?) AND revoked_at IS NULL`, id); err != nil {
		return Issued{}, err
	}
	if rotateIdentity {
		if generation == ^uint64(0) {
			return Issued{}, ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE credential_versions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE credential_id=UNHEX(?) AND generation=? AND revoked_at IS NULL`, id, generation); err != nil {
			return Issued{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_revocations
 (id,credential_id,through_generation,force_close,deadline,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,TRUE,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE,UTC_TIMESTAMP(6))`,
			mustNewID(), id, generation); err != nil {
			return Issued{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO credential_versions
 (credential_id,generation,principal_id,material_ref,valid_until)
 VALUES(UNHEX(?),?,UNHEX(?),?,?)`, id, generation+1, id, []byte("singbox-derived-v1"), time.UnixMilli(credUntilMs).UTC()); err != nil {
			return Issued{}, err
		}
	}
	token, digestToken, err := newToken()
	if err != nil {
		return Issued{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO subscription_tokens
 (digest,principal_id,project_id,entitlement_id,kind,expires_at)
 VALUES(?,UNHEX(?),UNHEX(?),UNHEX(?),'subscription',?)`,
		digestToken[:], id, project, entitlement, time.UnixMilli(tokenExpiryMs).UTC()); err != nil {
		return Issued{}, err
	}
	if rotateIdentity {
		if err := proxycontrol.RefreshEntitlementTx(ctx, tx, entitlement); err != nil {
			return Issued{}, err
		}
	}
	if err := saveIdempotency(ctx, tx, actor, project, "subscription.rotate", key, digest, encodeID(id)); err != nil {
		return Issued{}, err
	}
	actionDigest := sha256.Sum256([]byte("subscription.rotate|" + id + "|" + strconv.FormatBool(rotateIdentity)))
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "subscription.rotate", encodeID(id), actionDigest); err != nil {
		return Issued{}, err
	}
	if err := tx.Commit(); err != nil {
		return Issued{}, err
	}
	return Issued{ID: id, Value: token, ExpiresAt: formatMillis(tokenExpiryMs)}, nil
}

func (s *Service) RevokeSubscription(ctx context.Context, actor, project, key, id string) error {
	if !validKey(key) || !validID(actor) || !validID(project) || !validID(id) {
		return ErrInvalid
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	projectAccess, err := authorizeProject(ctx, tx, actor, project, true)
	if err != nil {
		return err
	}
	var entitlement string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(entitlement_id)) FROM proxy_principals
 WHERE id=UNHEX(?) AND project_id=UNHEX(?) AND kind='subscription' FOR UPDATE`, id, project).Scan(&entitlement)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte("subscription.revoke|" + id))
	found, _, err := idempotency(ctx, tx, actor, project, "subscription.revoke", key, digest)
	if err != nil {
		return err
	}
	if found {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT generation FROM credential_versions
 WHERE principal_id=UNHEX(?) AND credential_id=UNHEX(?) AND revoked_at IS NULL FOR UPDATE`, id, id)
	if err != nil {
		return err
	}
	var generations []uint64
	for rows.Next() {
		var generation uint64
		if err := rows.Scan(&generation); err != nil {
			rows.Close()
			return err
		}
		generations = append(generations, generation)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE credential_versions SET revoked_at=UTC_TIMESTAMP(6)
 WHERE principal_id=UNHEX(?) AND credential_id=UNHEX(?) AND revoked_at IS NULL`, id, id); err != nil {
		return err
	}
	for _, generation := range generations {
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_revocations
 (id,credential_id,through_generation,force_close,deadline,created_at)
 VALUES(UNHEX(?),UNHEX(?),?,TRUE,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE,UTC_TIMESTAMP(6))`,
			mustNewID(), id, generation); err != nil && !isDuplicate(err) {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE subscription_tokens SET revoked_at=UTC_TIMESTAMP(6)
 WHERE principal_id=UNHEX(?) AND revoked_at IS NULL`, id); err != nil {
		return err
	}
	if err := proxycontrol.RefreshEntitlementTx(ctx, tx, entitlement); err != nil {
		return err
	}
	if err := saveIdempotency(ctx, tx, actor, project, "subscription.revoke", key, digest, encodeID(id)); err != nil {
		return err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "subscription.revoke", encodeID(id), digest); err != nil {
		return err
	}
	return tx.Commit()
}

// RenderToken returns a sing-box client configuration for one live token.
// The response is deliberately limited to public client configuration.
func (s *Service) RenderToken(ctx context.Context, token string) ([]byte, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return nil, ErrNotFound
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var principal, entitlement string
	var tokenActive, tokenRevoked, entitlementActive, contractActive, contractLive bool
	var expiryMs int64
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(t.principal_id)),LOWER(HEX(t.entitlement_id)),
 t.expires_at>UTC_TIMESTAMP(6),t.revoked_at IS NOT NULL,
 e.state='active',c.state='active',c.valid_until>UTC_TIMESTAMP(6),
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',t.expires_at) DIV 1000
 FROM subscription_tokens t
 JOIN proxy_principals p ON p.id=t.principal_id AND p.kind='subscription'
 JOIN entitlements e ON e.id=t.entitlement_id AND e.project_id=t.project_id AND e.kind='subscription'
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE t.digest=?`, digest[:]).Scan(&principal, &entitlement, &tokenActive, &tokenRevoked,
		&entitlementActive, &contractActive, &contractLive, &expiryMs)
	if errors.Is(err, sql.ErrNoRows) || tokenRevoked {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !tokenActive {
		return nil, ErrExpired
	}
	if !entitlementActive || !contractActive || !contractLive {
		return nil, ErrUnavailable
	}
	var format string
	if err := tx.QueryRowContext(ctx, `SELECT format_key FROM proxy_principals WHERE id=UNHEX(?)`, principal).Scan(&format); err != nil {
		return nil, err
	}
	if !validFormat(format) {
		return nil, ErrUnavailable
	}
	var generation uint64
	var credentialActive, credentialRevoked bool
	err = tx.QueryRowContext(ctx, `SELECT generation,valid_until>UTC_TIMESTAMP(6),revoked_at IS NOT NULL
 FROM credential_versions WHERE principal_id=UNHEX(?) AND credential_id=UNHEX(?) ORDER BY generation DESC LIMIT 1`, principal, principal).
		Scan(&generation, &credentialActive, &credentialRevoked)
	if errors.Is(err, sql.ErrNoRows) || credentialRevoked {
		return nil, ErrUnavailable
	}
	if err != nil {
		return nil, err
	}
	if !credentialActive {
		return nil, ErrExpired
	}
	endpoints, err := s.readyEndpoints(ctx, tx, entitlement)
	if err != nil {
		return nil, err
	}
	return s.renderConfig(principal, generation, endpoints)
}
