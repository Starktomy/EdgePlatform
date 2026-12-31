package provision

import (
	"context"
	"database/sql"
	"errors"

	"edge.local/platform/apps/api/internal/proxycontrol"
)

// NodeMove carries explicit acknowledgements for the parts outside the
// control plane. A worker receipt cannot verify an external port mapping.
type NodeMove struct {
	Action             string `json:"action"`
	Revision           uint64 `json:"revision,string"`
	EndpointRevision   uint64 `json:"endpoint_revision,string"`
	Target             string `json:"target_machine_id,omitempty"`
	ListenPort         uint16 `json:"listen_port,omitempty"`
	ExternalVerified   bool   `json:"external_verified,omitempty"`
	Drained            bool   `json:"drained,omitempty"`
	AcceptInterruption bool   `json:"accept_interruption,omitempty"`
}

func (input NodeMove) valid() bool {
	if input.Revision == 0 || input.EndpointRevision == 0 || (input.Action == "handoff") != input.AcceptInterruption {
		return false
	}
	if input.Action == "prepare" {
		return validID(input.Target) && input.ListenPort >= 1024 && !input.ExternalVerified && !input.Drained
	}
	if input.Target != "" || input.ListenPort != 0 {
		return false
	}
	switch input.Action {
	case "switch", "rollback":
		return input.ExternalVerified && !input.Drained
	case "finish":
		return !input.ExternalVerified && input.Drained
	case "cancel", "retry", "handoff":
		return !input.ExternalVerified && !input.Drained
	}
	return false
}

func (s *Service) MigrateNode(ctx context.Context, actor, key, id string, input NodeMove) (string, error) {
	if !validID(id) || !input.valid() {
		return "", ErrInvalid
	}
	return s.writeResource(ctx, actor, key, "proxy.node."+input.Action, []any{id, input}, func(tx *sql.Tx) (string, error) {
		n, err := lockNode(ctx, tx, id, input.Revision)
		if err != nil {
			return "", err
		}
		if n.EndpointRevision != input.EndpointRevision {
			return "", ErrPrecondition
		}
		if !n.Enabled {
			return "", ruleError("node_disabled", "启用节点后才能开始迁移", ErrConflict)
		}
		var x NodeMigration
		var prepared uint64
		err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(source_machine_id)),LOWER(HEX(target_machine_id)),prepared_revision,switched_at IS NOT NULL,quota_handoff_at IS NOT NULL
 FROM proxy_node_migrations WHERE node_id=UNHEX(?) AND endpoint_id=UNHEX(?) FOR UPDATE`, n.ID, n.EndpointID).
			Scan(&x.Source, &x.Target, &prepared, &x.Switched, &x.QuotaHandoff)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if (input.Action == "prepare") != (errors.Is(err, sql.ErrNoRows)) {
			return "", ErrConflict
		}
		owner := n.MachineID
		switch input.Action {
		case "prepare":
			if err = s.prepareNode(ctx, tx, n, input); err != nil {
				return "", err
			}
		case "handoff", "retry":
			if x.Switched {
				return "", ErrConflict
			}
			if input.Action == "handoff" {
				if x.QuotaHandoff {
					return "", ErrConflict
				}
				if err = beginQuotaHandoff(ctx, tx, n, x, prepared); err != nil {
					return "", err
				}
			} else if err = s.retryTarget(ctx, tx, n, x); err != nil {
				return "", err
			}
		case "switch", "rollback":
			if x.Switched != (input.Action == "rollback") {
				return "", ErrConflict
			}
			owner = x.Target
			if x.Switched {
				owner = x.Source
				prepared = 1
			}
			if err = verifyNodeTarget(ctx, tx, n, owner, prepared); err != nil {
				return "", err
			}
			_, err = tx.ExecContext(ctx, `UPDATE proxy_node_migrations SET quota_handoff_at=NULL,switched_at=IF(switched_at IS NULL,UTC_TIMESTAMP(6),NULL)
 WHERE node_id=UNHEX(?)`, n.ID)
			if err != nil {
				return "", err
			}
		case "finish", "cancel":
			if x.Switched != (input.Action == "finish") {
				return "", ErrConflict
			}
			remove := x.Target
			if x.Switched {
				remove = x.Source
				if err = verifyNodeTarget(ctx, tx, n, x.Target, prepared); err != nil {
					return "", err
				}
				if err = ensureNodeDrained(ctx, tx, n.EndpointID, remove); err != nil {
					return "", err
				}
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_node_migrations WHERE node_id=UNHEX(?)", n.ID); err != nil {
				return "", err
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_endpoint_placements WHERE endpoint_id=UNHEX(?) AND machine_id=UNHEX(?)", n.EndpointID, remove); err != nil {
				return "", err
			}
			if err = refreshNode(ctx, tx, remove, n.EndpointID); err != nil {
				return "", err
			}
		}
		if x.QuotaHandoff && (input.Action == "cancel" || input.Action == "switch") {
			// The source may already have removed these identities. A new
			// entitlement revision lets the worker admit them after rollback.
			if err = advanceNodeRights(ctx, tx, n.EndpointID); err != nil {
				return "", err
			}
			if err = proxycontrol.RefreshSubscriptionMachineTx(ctx, tx, mustDecode(x.Source)); err != nil {
				return "", err
			}
		}
		_, err = tx.ExecContext(ctx, "UPDATE proxy_nodes SET machine_id=UNHEX(?),revision=revision+1 WHERE id=UNHEX(?)", owner, n.ID)
		return n.ID, err
	})
}

// The temporary placement is visible to the compiler only. Subscription
// delivery excludes it until the exact prepared target has been verified.
func (s *Service) prepareNode(ctx context.Context, tx *sql.Tx, n lockedNode, input NodeMove) error {
	if input.Target == n.MachineID {
		return ErrInvalid
	}
	var ttl uint32
	var overlap bool
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(c.ttl_seconds,?),
 EXISTS(SELECT 1 FROM proxy_endpoint_placements p WHERE p.endpoint_id=UNHEX(?) AND p.machine_id=m.id)
 FROM machines m LEFT JOIN singbox_controls c ON c.machine_id=m.id
 WHERE m.id=UNHEX(?) AND m.org_id=UNHEX(?) FOR UPDATE`, defaultReleaseTTL, n.EndpointID, input.Target, PlatformScopeID).Scan(&ttl, &overlap)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if overlap {
		return ruleError("node_duplicate_machine", "目标机器已经承载此入口", ErrConflict)
	}
	if err = checkNodePort(ctx, tx, input.Target, n.Transport, input.ListenPort); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_endpoint_placements
 (endpoint_id,machine_id,listen_ip,listen_port,tls_certificate_sha256,weight,enabled,created_at,updated_at)
 SELECT endpoint_id,UNHEX(?),listen_ip,?,tls_certificate_sha256,weight,TRUE,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)
 FROM proxy_endpoint_placements WHERE endpoint_id=UNHEX(?) AND machine_id=UNHEX(?)`, input.Target, input.ListenPort, n.EndpointID, n.MachineID)
	if err != nil {
		return err
	}
	if err = advanceNodeRights(ctx, tx, n.EndpointID); err != nil {
		return err
	}
	revision, err := s.publishMachineTx(ctx, tx, mustDecode(input.Target), ttl)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO proxy_node_migrations
 (node_id,endpoint_id,source_machine_id,target_machine_id,prepared_revision,started_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`, n.ID, n.EndpointID, n.MachineID, input.Target, revision)
	return err
}

func verifyNodeReceipt(ctx context.Context, tx *sql.Tx, n lockedNode, destination string, revision uint64) error {
	var on int
	err := tx.QueryRowContext(ctx, nodeReady+` AND t.endpoint_id=UNHEX(?) AND t.assignment_id=UNHEX(?)
 AND a.active_rev>=? FOR UPDATE`, n.EndpointID, destination, revision).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return ruleError("node_target_not_ready", "目标版本、回执或设备会话尚未就绪，当前入口保持原样", ErrConflict)
	}
	return err
}

func verifyNodeTarget(ctx context.Context, tx *sql.Tx, n lockedNode, destination string, revision uint64) error {
	if err := verifyNodeReceipt(ctx, tx, n, destination, revision); err != nil {
		return err
	}
	missing, err := missingNodeGrants(ctx, tx, n.EndpointID, destination)
	if err != nil {
		return err
	}
	if missing {
		return ruleError("node_target_rights_missing", "目标机器缺少有效凭据或剩余额度，请保留原节点并核对授权和额度回收", ErrConflict)
	}
	return checkNodeMinimum(ctx, tx, n, destination)
}

const eligibleNodeSubscribers = `SELECT 1 FROM proxy_group_members gm
 JOIN proxy_group_rights gr ON gr.group_id=gm.group_id AND gr.valid_until>UTC_TIMESTAMP(6)
 JOIN entitlements e ON e.id=gr.entitlement_id AND e.state='active' AND e.kind='subscription'
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)
 JOIN proxy_principals p ON p.entitlement_id=e.id AND p.project_id=e.project_id AND p.kind='subscription'
 JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 AND v.generation=(SELECT MAX(cv.generation) FROM credential_versions cv WHERE cv.credential_id=p.id)
 WHERE gm.endpoint_id=UNHEX(?) AND p.realm_id=UNHEX(?)
 AND NOT EXISTS(SELECT 1 FROM access_revocations rv WHERE rv.credential_id=v.credential_id AND rv.through_generation>=v.generation)`

const activeNodeGrant = `SELECT 1 FROM proxy_release_bindings b JOIN assignments aa ON aa.id=b.assignment_id AND b.revision=aa.active_rev
 JOIN quota_grants g ON g.id=b.grant_id AND g.assignment_id=aa.id AND g.state='active'
 AND g.consumed<g.reserved AND g.expires_at>UTC_TIMESTAMP(6)
 WHERE g.entitlement_id=e.id AND b.principal_id=p.id AND b.credential_id=p.id
 AND b.generation=v.generation AND b.valid_until>UTC_TIMESTAMP(6)`

func missingNodeGrants(ctx context.Context, tx *sql.Tx, endpoint, destination string) (bool, error) {
	// A positive runtime receipt can describe an empty user list if quota is
	// exhausted. Require an active grant for each eligible subscription first.
	var missing bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(`+eligibleNodeSubscribers+`
 AND NOT EXISTS(`+activeNodeGrant+` AND b.assignment_id=UNHEX(?) AND b.endpoint_id=gm.endpoint_id))`,
		endpoint, SubscriptionRealmID, destination).Scan(&missing)
	return missing, err
}

func checkNodeMinimum(ctx context.Context, tx *sql.Tx, n lockedNode, destination string) error {
	if n.minReady <= 1 {
		return nil
	}
	// The verified destination contributes one machine. Only current owners
	// of other ready listeners may contribute the rest. A staged or retiring
	// placement, an alias or a second inbound on the same host cannot count.
	const countOthers = `SELECT COUNT(DISTINCT t.assignment_id) ` + nodeReadyFrom + `
 AND t.assignment_id<>UNHEX(?) AND EXISTS(SELECT 1 FROM proxy_nodes nd
 JOIN proxy_endpoints ep ON ep.id=nd.endpoint_id AND ep.published_revision IS NOT NULL
 JOIN proxy_endpoint_placements pl ON pl.endpoint_id=nd.endpoint_id AND pl.machine_id=nd.machine_id AND pl.enabled
 WHERE nd.endpoint_id=t.endpoint_id AND nd.machine_id=t.assignment_id AND nd.id<>UNHEX(?) AND ep.service_id=UNHEX(?))`
	minimum := n.minReady - 1
	var others uint32
	err := tx.QueryRowContext(ctx, countOthers, destination, n.ID, n.ServiceID).Scan(&others)
	if err != nil {
		return err
	}
	if others < minimum {
		return ruleError("node_replica_minimum", "切换后就绪机器数低于该协议服务的最低要求", ErrConflict)
	}
	// An otherwise ready machine cannot satisfy the minimum for a customer
	// who has no rights or no live signed balance for that endpoint.
	var missing bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(`+eligibleNodeSubscribers+` AND (`+countOthers+`
 AND EXISTS(SELECT 1 FROM proxy_group_members mx JOIN proxy_group_rights rx ON rx.group_id=mx.group_id
 WHERE mx.endpoint_id=t.endpoint_id AND rx.entitlement_id=e.id AND rx.valid_until>UTC_TIMESTAMP(6))
 AND EXISTS(`+activeNodeGrant+` AND b.assignment_id=t.assignment_id AND b.endpoint_id=t.endpoint_id))<?)`,
		n.EndpointID, SubscriptionRealmID, destination, n.ID, n.ServiceID, minimum).Scan(&missing)
	if err != nil {
		return err
	}
	if missing {
		return ruleError("node_replica_minimum", "切换后部分订阅缺少足够的已授权就绪机器", ErrConflict)
	}
	return nil
}

func ensureNodeDrained(ctx context.Context, tx *sql.Tx, endpoint, machine string) error {
	var active bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connection_leases l
 JOIN proxy_lease_bindings b ON b.assignment_id=l.assignment_id AND b.binding_digest=l.binding_digest
 WHERE l.assignment_id=UNHEX(?) AND b.endpoint_id=UNHEX(?) AND l.expires_at>UTC_TIMESTAMP(6))`, machine, endpoint).Scan(&active)
	if err != nil {
		return err
	}
	if active {
		return ruleError("node_connections_active", "原机器还有有效连接租约，请等待排空", ErrConflict)
	}
	return nil
}
