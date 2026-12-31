package commerce

import (
	"context"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

type ForwardLogin struct {
	ID              string                     `json:"id"`
	EntitlementID   string                     `json:"entitlement_id"`
	Username        string                     `json:"username"`
	Protocols       []string                   `json:"protocols"`
	Region          string                     `json:"region"`
	State           string                     `json:"state"`
	Generation      string                     `json:"generation"`
	ExpiresAt       string                     `json:"expires_at"`
	FollowsContract bool                       `json:"follows_contract"`
	HTTPAddress     string                     `json:"http_address"`
	SOCKS5Address   string                     `json:"socks5_address"`
	AccessPolicy    proxycontrol.AccountPolicy `json:"access_policy"`
}

// Read the newest credential generation and its deployment state from the
// same snapshot. No password material is selected, even for an owner.
func (s *Service) ForwardLoginsPage(ctx context.Context, actor, project, after string, limit int) ([]ForwardLogin, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, _, err := s.forwardProject(ctx, actor, project, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),LOWER(HEX(p.entitlement_id)),p.login_key,v.generation,p.follows_contract,
 DATE_FORMAT(LEAST(v.valid_until,COALESCE(c.valid_until,v.valid_until)),'%Y-%m-%dT%H:%i:%s.%fZ'),
 CONCAT('127.0.0.1:',f.http_port),CONCAT('127.0.0.1:',f.socks_port),
 CASE WHEN v.revoked_at IS NOT NULL OR e.state='revoked' THEN 'revoked'
 WHEN c.valid_until<=UTC_TIMESTAMP(6) OR v.valid_until<=UTC_TIMESTAMP(6) OR c.state='expired' OR e.state='expired' THEN 'expired'
 WHEN e.state<>'active' OR c.state<>'active' THEN 'pending'
 WHEN k.cert_digest IS NULL THEN 'offline'
 WHEN f.active_revision<>f.revision OR f.ready_until IS NULL OR f.ready_until<=UTC_TIMESTAMP(6) THEN 'pending'
 WHEN NOT EXISTS(SELECT 1 FROM proxy_release_bindings b JOIN quota_grants g
 ON g.id=b.grant_id AND g.assignment_id=b.assignment_id
 WHERE g.entitlement_id=p.entitlement_id AND b.assignment_id=f.machine_id AND b.revision=f.active_revision AND b.principal_id=p.id
 AND b.credential_id=v.credential_id AND b.generation=v.generation AND b.valid_until>UTC_TIMESTAMP(6)
 AND g.state='active' AND g.consumed<g.reserved AND g.expires_at>UTC_TIMESTAMP(6)) THEN 'pending'
 ELSE 'active' END
 FROM proxy_principals p JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 JOIN entitlements e ON e.project_id=p.project_id AND e.id=p.entitlement_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 JOIN forward_control f ON f.id=1
 LEFT JOIN machines m ON m.id=f.machine_id AND m.lifecycle='online'
 LEFT JOIN machine_sessions s ON s.machine_id=m.id AND s.epoch=m.session_epoch AND s.lease_until>UTC_TIMESTAMP(6)
 LEFT JOIN machine_credentials k ON k.machine_id=m.id AND k.cert_digest=s.cert_digest AND k.auth_epoch=m.auth_epoch
 AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)
 WHERE p.project_id=UNHEX(?) AND p.realm_id=UNHEX(?) AND p.kind='forward'
 AND v.generation=(SELECT MAX(x.generation) FROM credential_versions x WHERE x.credential_id=p.id)
 AND (?='' OR p.id>UNHEX(?)) ORDER BY p.id LIMIT ?`, project, ForwardRealmID, after, after, limit+1)
	items, err := collectRows(rows, err, func(v *ForwardLogin) []any {
		v.Protocols = []string{"http", "socks5"}
		v.Region = "local"
		return []any{&v.ID, &v.EntitlementID, &v.Username, &v.Generation, &v.FollowsContract, &v.ExpiresAt, &v.HTTPAddress, &v.SOCKS5Address, &v.State}
	})
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(items))
	for i := range items {
		ids[i] = items[i].ID
	}
	policies, err := proxycontrol.LatestPoliciesTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].AccessPolicy = policies[items[i].ID]
	}
	return items, nil
}
