package provision

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sort"
	"strings"

	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/apps/api/internal/subscription"
	"edge.local/platform/contracts/policy"
)

// Service name and readiness threshold are evaluated at subscription render
// time. Wire protocol and listener configuration remain immutable.
type ServiceEdit struct {
	Name     *string
	MinReady *uint32
}

func (s *Service) UpdateService(ctx context.Context, actor, key, id string, revision uint64, input ServiceEdit) (string, error) {
	if !validID(id) || revision == 0 || input.Name == nil && input.MinReady == nil ||
		input.Name != nil && !validName(*input.Name, 96) || input.MinReady != nil && *input.MinReady == 0 {
		return "", ErrInvalid
	}
	return s.writeResource(ctx, actor, key, "proxy.service.update", []any{id, revision, input}, func(tx *sql.Tx) (string, error) {
		var current uint64
		err := tx.QueryRowContext(ctx, "SELECT revision FROM proxy_services WHERE org_id=UNHEX(?) AND id=UNHEX(?) FOR UPDATE", PlatformScopeID, id).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if current != revision {
			return "", ErrPrecondition
		}
		if current == maxUint64() {
			return "", ErrConflict
		}
		_, err = tx.ExecContext(ctx, `UPDATE proxy_services SET name=COALESCE(?,name),min_ready=COALESCE(?,min_ready),revision=revision+1
 WHERE org_id=UNHEX(?) AND id=UNHEX(?)`, input.Name, input.MinReady, PlatformScopeID, id)
		return id, err
	})
}

// The advertised address is read at subscription render time. Listeners,
// certificates and the machine release acknowledged by the worker are unchanged.
func (s *Service) UpdateEndpointAddress(ctx context.Context, actor, key, id string, revision uint64, host string, port uint16) (string, error) {
	if !validID(id) || revision == 0 || port == 0 || host == "" {
		return "", ErrInvalid
	}
	return s.writeResource(ctx, actor, key, "proxy.endpoint.address", []any{id, revision, host, port}, func(tx *sql.Tx) (string, error) {
		var current uint64
		var profile policy.Profile
		var options []byte
		var serviceID string
		err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(e.service_id)),e.catalog_revision,s.protocol,s.link_transport,s.security_mode,s.flow_key,s.client_options
 FROM proxy_endpoints e JOIN proxy_services s ON s.id=e.service_id
 WHERE e.id=UNHEX(?) AND s.org_id=UNHEX(?) FOR UPDATE`, id, PlatformScopeID).
			Scan(&serviceID, &current, &profile.Protocol, &profile.Transport, &profile.Security, &profile.Flow, &options)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if current != revision {
			return "", ErrPrecondition
		}
		if current == maxUint64() {
			return "", ErrConflict
		}
		if !validEndpointAddress(profile, options, host) {
			return "", ErrInvalid
		}
		if err = checkAddressAlias(ctx, tx, serviceID, host, port); err != nil {
			return "", err
		}
		var migrating, changedTLS bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_node_migrations WHERE endpoint_id=UNHEX(?)),
 EXISTS(SELECT 1 FROM proxy_node_aliases a JOIN proxy_nodes n ON n.id=a.node_id
 WHERE n.endpoint_id=UNHEX(?) AND LOWER(a.host)<>LOWER(?))`, id, id, host).Scan(&migrating, &changedTLS); err != nil {
			return "", err
		}
		if migrating {
			return "", ruleError("node_migrating", "请先完成节点迁移", ErrConflict)
		}
		if profile.Security == "tls" && changedTLS {
			o, err := subscription.ParseServiceOptions(profile, options)
			if err != nil || o.ServerName == "" {
				return "", ruleError("node_alias_tls_name", "请先核对 TLS 别名与服务器名称", ErrConflict)
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE proxy_endpoints SET host=?,port=?,catalog_revision=catalog_revision+1
 WHERE id=UNHEX(?)`, host, port, id)
		return id, err
	})
}

func groupEndpoints(input CreateGroupInput) ([]string, error) {
	if !validName(input.Name, 96) || !validName(input.Region, 96) || len(input.EndpointIDs) == 0 || len(input.EndpointIDs) > 128 {
		return nil, ErrInvalid
	}
	ids := slices.Clone(input.EndpointIDs)
	sort.Strings(ids)
	for i, id := range ids {
		if !validID(id) || i > 0 && ids[i-1] == id {
			return nil, ErrInvalid
		}
	}
	return ids, nil
}

func lockGroupEndpoints(ctx context.Context, tx *sql.Tx, ids []string) error {
	args := []any{PlatformScopeID}
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := tx.QueryContext(ctx, `SELECT e.id FROM proxy_endpoints e JOIN proxy_services s ON s.id=e.service_id
 WHERE s.org_id=UNHEX(?) AND e.id IN (`+strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(ids)), ",")+`) ORDER BY e.id FOR UPDATE`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if count != len(ids) {
		return ErrNotFound
	}
	return nil
}

func (s *Service) UpdateGroup(ctx context.Context, actor, key, id string, revision uint64, input CreateGroupInput) (string, error) {
	ids, err := groupEndpoints(input)
	if err != nil || !validID(id) || revision == 0 {
		return "", ErrInvalid
	}
	input.EndpointIDs = ids
	return s.writeResource(ctx, actor, key, "proxy.group.update", []any{id, revision, input}, func(tx *sql.Tx) (string, error) {
		var current uint64
		err := tx.QueryRowContext(ctx, "SELECT revision FROM proxy_groups WHERE id=UNHEX(?) FOR UPDATE", id).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if current != revision {
			return "", ErrPrecondition
		}
		if current == maxUint64() {
			return "", ErrConflict
		}
		if err = lockGroupEndpoints(ctx, tx, ids); err != nil {
			return "", err
		}
		old, err := loadGroupTx(ctx, tx, id)
		if err != nil {
			return "", err
		}
		_, err = tx.ExecContext(ctx, "UPDATE proxy_groups SET name=?,region=?,revision=revision+1 WHERE id=UNHEX(?)", input.Name, input.Region, id)
		if err != nil || slices.Equal(old.EndpointIDs, ids) {
			return id, err
		}
		for _, ep := range ids {
			if slices.Contains(old.EndpointIDs, ep) {
				continue
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO proxy_group_members(id,group_id,endpoint_id) VALUES(UNHEX(?),UNHEX(?),UNHEX(?))", mustNewID(), id, ep); err != nil {
				return "", err
			}
		}
		// Refresh once over the union. Removed machines must also drop old
		// bindings. The compiler sees only the final membership after commit.
		if _, err = tx.ExecContext(ctx, `UPDATE entitlements e JOIN proxy_group_rights r ON e.id=r.entitlement_id
 SET e.revision=e.revision+1 WHERE r.group_id=UNHEX(?)`, id); err != nil {
			return "", err
		}
		if err = proxycontrol.RefreshGroupTx(ctx, tx, id); err != nil {
			return "", err
		}
		for _, ep := range old.EndpointIDs {
			if slices.Contains(ids, ep) {
				continue
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_group_members WHERE group_id=UNHEX(?) AND endpoint_id=UNHEX(?)", id, ep); err != nil {
				return "", err
			}
		}
		return id, nil
	})
}
