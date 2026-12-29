package provision

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/netip"
)

type EgressPool struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	Members int    `json:"members"`
}

type EgressMember struct {
	ID string `json:"id"`
	EgressInput
}

type EgressInput struct {
	MachineID string `json:"machine_id"`
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
}

type ProxyMachine struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Domain   string `json:"fault_domain"`
	Mode     string `json:"mode"`
	Online   bool   `json:"online"`
	PoolID   string `json:"pool_id,omitempty"`
	Revision uint64 `json:"revision,string"`
	Desired  uint64 `json:"desired_revision,string"`
	Active   uint64 `json:"active_revision,string"`
	Ready    bool   `json:"ready"`
	Rejected bool   `json:"rejected"`
}

func (s *Service) egressQuery(ctx context.Context, actor, after string, limit int) (*sql.Tx, error) {
	if limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return nil, err
	}
	if err = authorizeStaff(ctx, tx, actor, false); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func (s *Service) EgressPools(ctx context.Context, actor, after string, limit int) ([]EgressPool, error) {
	tx, err := s.egressQuery(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.id)),p.name,p.region,
 (SELECT COUNT(DISTINCT machine_id) FROM egress_addresses WHERE pool_id=p.id)
 FROM egress_pools p WHERE p.managed AND (?='' OR p.id>UNHEX(?)) ORDER BY p.id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EgressPool, 0, limit+1)
	for rows.Next() {
		var p EgressPool
		if err = rows.Scan(&p.ID, &p.Name, &p.Region, &p.Members); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Service) EgressMembers(ctx context.Context, actor, pool, after string, limit int) ([]EgressMember, error) {
	if !validID(pool) {
		return nil, ErrInvalid
	}
	tx, err := s.egressQuery(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = checkPool(ctx, tx, pool, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT MIN(LOWER(HEX(id))),LOWER(HEX(machine_id)),
 COALESCE(MAX(IF(OCTET_LENGTH(ip)=4,INET6_NTOA(ip),NULL)),''),
 COALESCE(MAX(IF(OCTET_LENGTH(ip)=16,INET6_NTOA(ip),NULL)),'')
 FROM egress_addresses WHERE pool_id=UNHEX(?) AND (?='' OR machine_id>UNHEX(?))
 GROUP BY machine_id ORDER BY machine_id LIMIT ?`, pool, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EgressMember, 0, limit+1)
	for rows.Next() {
		var m EgressMember
		if err = rows.Scan(&m.ID, &m.MachineID, &m.IPv4, &m.IPv6); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Expose only proxy inventory and the release that the worker acknowledged.
// Do not grant a proxy operator machine enrollment, session or CA access.
const proxyMachineScope = `m.org_id=UNHEX(?) AND (EXISTS(SELECT 1 FROM forward_control f WHERE f.machine_id=m.id)
 OR JSON_CONTAINS(m.capabilities,'"singbox_v1"') OR EXISTS(SELECT 1 FROM singbox_controls sc WHERE sc.machine_id=m.id)
 OR EXISTS(SELECT 1 FROM proxy_egress_selections e WHERE e.machine_id=m.id))`

func (s *Service) ProxyMachines(ctx context.Context, actor, after string, limit int) ([]ProxyMachine, error) {
	tx, err := s.egressQuery(ctx, actor, after, limit)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(m.id)),m.name,m.fault_domain,
 IF(f.machine_id IS NOT NULL,'forward','subscription'),s.machine_id IS NOT NULL,
 COALESCE(LOWER(HEX(e.pool_id)),''),COALESCE(e.revision,1),COALESCE(f.revision,c.revision,0),
 COALESCE(f.active_revision,c.active_revision,0),COALESCE(f.ready_until,c.ready_until,'1970-01-01')>UTC_TIMESTAMP(6),
 COALESCE(fr.verified,sr.verified,TRUE)=FALSE
 FROM machines m LEFT JOIN proxy_egress_selections e ON e.machine_id=m.id
 LEFT JOIN forward_control f ON f.machine_id=m.id LEFT JOIN singbox_controls c ON c.machine_id=m.id
 LEFT JOIN forward_releases fr ON fr.machine_id=f.machine_id AND fr.revision=f.revision
 LEFT JOIN singbox_releases sr ON sr.machine_id=c.machine_id AND sr.revision=c.revision
 LEFT JOIN machine_sessions s ON s.machine_id=m.id AND s.epoch=m.session_epoch
 AND s.lease_until>UTC_TIMESTAMP(6) AND m.lifecycle='online'
 AND EXISTS(SELECT 1 FROM machine_credentials k WHERE k.machine_id=m.id AND k.cert_digest=s.cert_digest
 AND k.auth_epoch=m.auth_epoch AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6))
 WHERE `+proxyMachineScope+` AND m.lifecycle NOT IN ('revoked','retired')
 AND (?='' OR m.id>UNHEX(?)) ORDER BY m.id LIMIT ?`, PlatformScopeID, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProxyMachine, 0, limit+1)
	for rows.Next() {
		var m ProxyMachine
		if err = rows.Scan(&m.ID, &m.Name, &m.Domain, &m.Mode, &m.Online, &m.PoolID, &m.Revision, &m.Desired, &m.Active, &m.Ready, &m.Rejected); err != nil {
			return nil, err
		}
		m.Ready = m.Online && !m.Rejected && m.Ready && m.Active > 0 && m.Active == m.Desired
		out = append(out, m)
	}
	return out, rows.Err()
}

func lockPool(ctx context.Context, tx *sql.Tx, id string) error {
	return checkPool(ctx, tx, id, true)
}

func checkPool(ctx context.Context, tx *sql.Tx, id string, lock bool) error {
	var ok int
	query := `SELECT 1 FROM egress_pools WHERE id=UNHEX(?) AND managed AND NOT exclusive_ip`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *Service) egressWrite(ctx context.Context, actor, key, action string, input any, apply func(*sql.Tx) (string, error)) (string, error) {
	if !validKey(key) {
		return "", ErrInvalid
	}
	digest, err := digestJSON(action, input)
	if err != nil {
		return "", err
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err = authorizeStaff(ctx, tx, actor, true); err != nil {
		return "", err
	}
	found, prior, err := idempotency(ctx, tx, actor, action, key, digest)
	if err != nil {
		return "", err
	}
	if found {
		if len(prior) != 16 {
			return "", ErrConflict
		}
		return hex.EncodeToString(prior), nil
	}
	id, err := apply(tx)
	if isDuplicate(err) {
		return "", ErrConflict
	}
	if err != nil {
		return "", err
	}
	raw := mustDecode(id)
	if err = saveIdempotency(ctx, tx, actor, action, key, digest, raw); err != nil {
		return "", err
	}
	if err = recordAudit(ctx, tx, actor, action, raw, digest); err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func (s *Service) CreateEgressPool(ctx context.Context, actor, key, name, region string, exclusive bool) (string, error) {
	if !validName(name, 96) || !validName(region, 96) || exclusive {
		return "", ErrInvalid
	}
	return s.egressWrite(ctx, actor, key, "egress.pool.create", []string{name, region}, func(tx *sql.Tx) (string, error) {
		id := mustNewID()
		_, err := tx.ExecContext(ctx, `INSERT INTO egress_pools(id,name,region,exclusive_ip,managed)
 VALUES(UNHEX(?),?,?,FALSE,TRUE)`, id, name, region)
		return id, err
	})
}

func sourceIP(raw string, v4 bool) (netip.Addr, error) {
	if raw == "" {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Is4() != v4 || ip.Is4In6() || ip.Zone() != "" ||
		(!ip.IsGlobalUnicast() && !ip.IsLoopback()) || ip.Is4() && ip.As4()[0] == 0 {
		return netip.Addr{}, ErrInvalid
	}
	return ip, nil
}

func lockProxyMachine(ctx context.Context, tx *sql.Tx, machine string) (string, uint64, error) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(m.id)) FROM machines m WHERE m.id=UNHEX(?) AND `+
		proxyMachineScope+` AND m.lifecycle NOT IN ('revoked','retired') FOR UPDATE`, machine, PlatformScopeID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, ErrNotFound
	}
	if err != nil {
		return "", 0, err
	}
	var pool string
	var version uint64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(LOWER(HEX(pool_id)),''),revision
 FROM proxy_egress_selections WHERE machine_id=UNHEX(?) FOR UPDATE`, machine).Scan(&pool, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 1, nil
	}
	return pool, version, err
}

func (s *Service) AddEgressMember(ctx context.Context, actor, key, pool string, in EgressInput) (string, error) {
	v4, err4 := sourceIP(in.IPv4, true)
	v6, err6 := sourceIP(in.IPv6, false)
	if !validID(pool) || !validID(in.MachineID) || err4 != nil || err6 != nil || !v4.IsValid() && !v6.IsValid() ||
		v4.IsValid() && v6.IsValid() && v4.IsLoopback() != v6.IsLoopback() {
		return "", ErrInvalid
	}
	return s.egressWrite(ctx, actor, key, "egress.member.create", []any{pool, in}, func(tx *sql.Tx) (string, error) {
		selected, _, err := lockProxyMachine(ctx, tx, in.MachineID)
		if err != nil {
			return "", err
		}
		if selected == pool {
			return "", ErrConflict
		}
		if err = lockPool(ctx, tx, pool); err != nil {
			return "", err
		}
		var exists bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM egress_addresses WHERE pool_id=UNHEX(?) AND machine_id=UNHEX(?))`, pool, in.MachineID).Scan(&exists)
		if err != nil {
			return "", err
		}
		if exists {
			return "", ErrConflict
		}
		var member string
		for _, ip := range []netip.Addr{v4, v6} {
			if !ip.IsValid() {
				continue
			}
			id := mustNewID()
			if member == "" || id < member {
				member = id
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO egress_addresses(id,pool_id,machine_id,ip,state)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,'available')`, id, pool, in.MachineID, ip.AsSlice())
			if err != nil {
				return "", err
			}
		}
		return member, nil
	})
}

// SelectEgressPool changes only the desired snapshot. Active revisions advance
// independently on a verified receipt. A blank member explicitly restores the
// existing host/legacy policy, never as a fallback for an invalid selection.
func (s *Service) SelectEgressPool(ctx context.Context, actor, key, machine, member string, version uint64) (string, error) {
	if !validID(machine) || member != "" && !validID(member) || version == 0 {
		return "", ErrInvalid
	}
	return s.egressWrite(ctx, actor, key, "egress.select", []any{machine, member, version}, func(tx *sql.Tx) (string, error) {
		current, revision, err := lockProxyMachine(ctx, tx, machine)
		if err != nil {
			return "", err
		}
		if revision != version {
			return "", ErrPrecondition
		}
		var pool string
		if member != "" {
			err = tx.QueryRowContext(ctx, "SELECT LOWER(HEX(pool_id)) FROM egress_addresses WHERE machine_id=UNHEX(?) AND id=UNHEX(?)", machine, member).Scan(&pool)
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrNotFound
			}
			if err != nil {
				return "", err
			}
		}
		if current == pool {
			return "", ErrConflict
		}
		if pool != "" {
			if err = checkPool(ctx, tx, pool, false); err != nil {
				return "", err
			}
			var count, families, blocked int
			err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COUNT(DISTINCT OCTET_LENGTH(a.ip)),
 COALESCE(SUM(a.state<>'available' OR d.address_id IS NOT NULL),0) FROM egress_addresses a
 LEFT JOIN dedicated_egress d ON d.address_id=a.id AND d.released_at IS NULL
 WHERE a.pool_id=UNHEX(?) AND a.machine_id=UNHEX(?)`, pool, machine).Scan(&count, &families, &blocked)
			if err != nil {
				return "", err
			}
			if count == 0 || families != count || blocked != 0 {
				return "", ruleError("egress_unavailable", "该出口池没有可用的本机地址", ErrConflict)
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO proxy_egress_selections(machine_id,pool_id,revision,updated_at)
 VALUES(UNHEX(?),UNHEX(NULLIF(?,'')),2,UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE pool_id=VALUES(pool_id),
 revision=revision+1,updated_at=UTC_TIMESTAMP(6)`, machine, pool)
		if err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE forward_control SET revision=revision+1,ready_until=NULL WHERE machine_id=UNHEX(?)`, machine); err != nil {
			return "", err
		}
		if err = invalidateSubscriptionMachine(ctx, tx, mustDecode(machine)); err != nil {
			return "", err
		}
		return machine, nil
	})
}

// Member IDs are immutable. A delayed delete or activation cannot affect an
// address pair that was removed and recreated on the same machine.
func (s *Service) RemoveEgressMember(ctx context.Context, actor, key, pool, member string) (string, error) {
	if !validID(pool) || !validID(member) {
		return "", ErrInvalid
	}
	return s.egressWrite(ctx, actor, key, "egress.member.remove", []string{pool, member}, func(tx *sql.Tx) (string, error) {
		var machine string
		err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(machine_id)) FROM egress_addresses WHERE id=UNHEX(?) AND pool_id=UNHEX(?)`, member, pool).Scan(&machine)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		var state string
		err = tx.QueryRowContext(ctx, "SELECT lifecycle FROM machines WHERE id=UNHEX(?) AND org_id=UNHEX(?) FOR UPDATE", machine, PlatformScopeID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if err = lockPool(ctx, tx, pool); err != nil {
			return "", err
		}
		var active, matched bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_egress_selections WHERE machine_id=UNHEX(?) AND pool_id=UNHEX(?)),
 EXISTS(SELECT 1 FROM egress_addresses WHERE id=UNHEX(?) AND pool_id=UNHEX(?) AND machine_id=UNHEX(?))`, machine, pool, member, pool, machine).Scan(&active, &matched)
		if err != nil {
			return "", err
		}
		if !matched {
			return "", ErrNotFound
		}
		if active {
			if state != "revoked" && state != "retired" {
				return "", ruleError("egress_selected", "请先切换该节点的出口", ErrConflict)
			}
			if _, err = tx.ExecContext(ctx, "DELETE FROM proxy_egress_selections WHERE machine_id=UNHEX(?)", machine); err != nil {
				return "", err
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM egress_addresses WHERE machine_id=UNHEX(?) AND pool_id=UNHEX(?)", machine, pool)
		return member, err
	})
}

func (s *Service) RemoveEgressPool(ctx context.Context, actor, key, pool string) (string, error) {
	if !validID(pool) {
		return "", ErrInvalid
	}
	return s.egressWrite(ctx, actor, key, "egress.pool.remove", pool, func(tx *sql.Tx) (string, error) {
		if err := lockPool(ctx, tx, pool); err != nil {
			return "", err
		}
		var used bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM egress_addresses WHERE pool_id=UNHEX(?))
 OR EXISTS(SELECT 1 FROM proxy_egress_selections WHERE pool_id=UNHEX(?))`, pool, pool).Scan(&used)
		if err != nil {
			return "", err
		}
		if used {
			return "", ruleError("egress_not_empty", "请先移除所有出口池成员", ErrConflict)
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM egress_pools WHERE id=UNHEX(?)", pool)
		return pool, err
	})
}
