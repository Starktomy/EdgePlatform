// Package machineresources serializes host network claims across all workers.
// Each node currently executes its managed workers in the host namespace.
package machineresources

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
)

var ErrConflict = errors.New("machine role disabled or listener occupied")
var hostNS = make([]byte, 16)

type binding struct {
	ip        netip.Addr
	transport string
	port      int
	v6Only    bool
}

func (a binding) overlaps(b binding) bool {
	if a.transport != b.transport || a.port != b.port {
		return false
	}
	if a.ip.Is4() == b.ip.Is4() {
		return a.ip == b.ip || a.ip.IsUnspecified() || b.ip.IsUnspecified()
	}
	return a.ip.Is6() && !a.v6Only && a.ip.IsUnspecified() || b.ip.Is6() && !b.v6Only && b.ip.IsUnspecified()
}

func CheckPort(ctx context.Context, tx *sql.Tx, machineID, ip, transport string, port, module int) error {
	machine, err := hex.DecodeString(machineID)
	addr, addrErr := netip.ParseAddr(ip)
	if len(machine) != 16 || err != nil || addrErr != nil || addr.Zone() != "" || transport != "tcp" && transport != "udp" || port < 1 || port > 65535 {
		return ErrConflict
	}
	return check(ctx, tx, machine, nil, module, 0, []binding{{addr.Unmap(), transport, port, false}}, false)
}

func ReserveProxy(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64, plan *artifact.ProxyPlan) error {
	var list []*artifact.Listener
	for _, in := range plan.Inbounds {
		list = append(list, in.Listener)
	}
	return Reserve(ctx, tx, machine, machine, 4, revision, list)
}

func Reserve(ctx context.Context, tx *sql.Tx, machine, assignment []byte, module int, revision uint64, list []*artifact.Listener) error {
	return reserve(ctx, tx, machine, assignment, module, revision, list, false)
}

func reserve(ctx context.Context, tx *sql.Tx, machine, assignment []byte, module int, revision uint64, list []*artifact.Listener, prebound bool) error {
	if len(machine) != 16 || len(assignment) != 16 || revision == 0 {
		return ErrConflict
	}
	items := make([]binding, 0, len(list))
	for _, l := range list {
		ip, ok := netip.AddrFromSlice(l.GetAddress())
		if !ok || ip.Is4In6() || l.Port < 1 || l.Port > 65535 || (l.Ipv6Only && ip.Is4()) {
			return ErrConflict
		}
		transport := "tcp"
		if l.Transport == artifact.Listener_UDP {
			transport = "udp"
		} else if l.Transport != artifact.Listener_TCP {
			return ErrConflict
		}
		items = append(items, binding{ip, transport, int(l.Port), l.Ipv6Only})
	}
	return check(ctx, tx, machine, assignment, module, revision, items, prebound)
}

// The machine row is always locked before reading observations and reserving
// listeners. Existing active claims survive an unverified replacement.
func check(ctx context.Context, tx *sql.Tx, machine, assignment []byte, module int, revision uint64, items []binding, prebound bool) error {
	var routing, cdn, proxy, legacy bool
	var sample []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(p.allow_routing,1),COALESCE(p.allow_cdn,1),COALESCE(p.allow_proxy,1),n.snapshot,
 EXISTS(SELECT 1 FROM assignments a WHERE a.machine_id=m.id AND a.module=? AND a.active_rev>0 AND a.retired_at IS NULL
 AND NOT EXISTS(SELECT 1 FROM listener_claims c WHERE c.assignment_id=a.id AND c.status='active'))
 FROM machines m LEFT JOIN machine_resource_policies p ON p.machine_id=m.id
 LEFT JOIN machine_network_inventory n ON n.machine_id=m.id AND n.session_epoch=m.session_epoch
 AND n.received_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND
 WHERE m.id=? AND m.lifecycle<>'revoked' FOR UPDATE`, module, machine).Scan(&routing, &cdn, &proxy, &sample, &legacy)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if module < 2 || module > 4 || ![]bool{routing, cdn, proxy}[module-2] {
		return ErrConflict
	}
	var observed control.NetworkInventory
	if len(sample) > 0 {
		if err := json.Unmarshal(sample, &observed); err != nil {
			return err
		}
	}
	// Each release is a full snapshot. A retry for the same assignment must
	// not accumulate unbounded reservations while the node is unreachable.
	if assignment != nil {
		_, err = tx.ExecContext(ctx, "DELETE FROM listener_claims WHERE assignment_id=? AND status='reserved' AND plan_revision<=?", assignment, revision)
		if err != nil {
			return err
		}
	}
	for index, b := range items {
		if slices.ContainsFunc(items[:index], b.overlaps) {
			return ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO port_locks(machine_id,netns_id,transport,port) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE port=VALUES(port)`, machine, hostNS, b.transport, b.port); err != nil {
			return err
		}
		owned, err := occupied(ctx, tx, machine, assignment, module, b)
		if err != nil {
			return err
		}
		// Old releases have no listener ledger. Their first refresh adopts the
		// assignment after cross-module checks. Local workers still verify bind().
		if !prebound && !owned && !(legacy && assignment != nil) {
			for _, s := range observed.Sockets {
				if s == nil || s.Transport != b.transport || int(s.Port) != b.port {
					continue
				}
				ip, e := netip.ParseAddr(s.Address)
				if e != nil || b.overlaps(binding{ip, s.Transport, int(s.Port), false}) {
					return ErrConflict
				}
			}
		}
		if assignment == nil {
			continue
		}
		id := make([]byte, 16)
		rand.Read(id)
		_, err = tx.ExecContext(ctx, `INSERT INTO listener_claims(id,assignment_id,machine_id,netns_id,transport,port,bind_ip,v6_only,status,plan_revision)
 VALUES(?,?,?,?,?,?,?,?,'reserved',?)`, id, assignment, machine, hostNS, b.transport, b.port, b.ip.AsSlice(), b.v6Only, revision)
		if err != nil {
			return err
		}
	}
	return nil
}

func occupied(ctx context.Context, tx *sql.Tx, machine, assignment []byte, module int, b binding) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.assignment_id,c.bind_ip,c.v6_only,a.module,c.status FROM listener_claims c
 JOIN assignments a ON a.id=c.assignment_id AND a.retired_at IS NULL
 WHERE c.machine_id=? AND c.netns_id=? AND c.transport=? AND c.port=? AND c.status<>'released' FOR UPDATE`, machine, hostNS, b.transport, b.port)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	owned := false
	for rows.Next() {
		var id, addr []byte
		var v6Only bool
		var other int
		var state string
		if err := rows.Scan(&id, &addr, &v6Only, &other, &state); err != nil {
			return false, err
		}
		ip, ok := netip.AddrFromSlice(addr)
		if !ok {
			return false, ErrConflict
		}
		if b.overlaps(binding{ip.Unmap(), b.transport, b.port, v6Only}) {
			if other != module || assignment != nil && !bytes.Equal(assignment, id) {
				return false, ErrConflict
			}
			owned = owned || state == "active"
		}
	}
	return owned, rows.Err()
}

// Settle is called in the same transaction as the authenticated receipt.
// A late receipt must never clear a newer reservation or active listener.
func Settle(ctx context.Context, tx *sql.Tx, v *control.Version, verified bool) error {
	id, rev := v.GetTarget().GetAssignmentId(), v.GetRevision()
	if len(id) != 16 || rev == 0 {
		return ErrConflict
	}
	if !verified {
		_, err := tx.ExecContext(ctx, "DELETE FROM listener_claims WHERE assignment_id=? AND plan_revision=? AND status='reserved'", id, rev)
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE c FROM listener_claims c JOIN assignments a ON a.id=c.assignment_id
 WHERE c.assignment_id=? AND a.active_rev=? AND a.desired_rev=? AND c.plan_revision<?`, id, rev, rev, rev)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE listener_claims c JOIN assignments a ON a.id=c.assignment_id
 SET c.status='active' WHERE c.assignment_id=? AND c.plan_revision=? AND a.active_rev=? AND c.status='reserved'`, id, rev, rev)
	return err
}

func ReserveCDN(ctx context.Context, tx *sql.Tx, machine, assignment []byte, revision uint64, plan *artifact.CDNPlan) error {
	// The worker binds sockets at startup, before the first signed site plan.
	// Prove the complete listener set before treating a socket as our own.
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT features FROM machine_worker_health WHERE machine_id=? AND module=3 AND reachable
 AND updated_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND AND last_probe_unix_ms BETWEEN
 UNIX_TIMESTAMP(UTC_TIMESTAMP(3)-INTERVAL 90 SECOND)*1000 AND UNIX_TIMESTAMP(UTC_TIMESTAMP(3)+INTERVAL 10 SECOND)*1000`, machine).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var features []string
	if raw != nil && json.Unmarshal(raw, &features) != nil {
		return ErrConflict
	}
	var bound []netip.AddrPort
	for _, f := range features {
		if strings.HasPrefix(f, policy.CDNBindPrefix) {
			ap, ok := policy.CDNBinding(f)
			if !ok || slices.Contains(bound, ap) || len(bound) == 8 {
				return ErrConflict
			}
			bound = append(bound, ap)
		}
	}
	listeners := slices.Clone(plan.GetListeners())
	prebound := len(bound) > 0
	if prebound {
		if len(bound) != len(listeners) {
			return ErrConflict
		}
		for i, l := range listeners {
			ip, ok := netip.AddrFromSlice(l.GetAddress())
			if !ok || ip.Is4In6() || l.Transport != artifact.Listener_TCP || l.Ipv6Only {
				return ErrConflict
			}
			match := slices.IndexFunc(bound, func(ap netip.AddrPort) bool {
				b := ap.Addr()
				return uint32(ap.Port()) == l.Port && (b == ip || len(listeners) == 1 && b.IsUnspecified() && (b.Is6() || ip.Is4()))
			})
			if match < 0 {
				return ErrConflict
			}
			listeners[i] = &artifact.Listener{Address: bound[match].Addr().AsSlice(), Port: l.Port, Transport: artifact.Listener_TCP}
			bound = slices.Delete(bound, match, match+1)
		}
	}
	if slices.Contains(features, "http3") {
		for _, l := range listeners {
			listeners = append(listeners, &artifact.Listener{Address: l.GetAddress(), Port: l.GetPort(), Ipv6Only: l.GetIpv6Only(), Transport: artifact.Listener_UDP})
		}
	}
	return reserve(ctx, tx, machine, assignment, 3, revision, listeners, prebound)
}

func ReserveRouting(ctx context.Context, tx *sql.Tx, machine, assignment []byte, revision uint64, plan *artifact.RouterPlan) error {
	var list []*artifact.Listener
	add := func(port uint32, protocol artifact.Listener_Transport) {
		list = append(list, &artifact.Listener{Address: netip.IPv6Unspecified().AsSlice(), Port: port, Transport: protocol})
	}
	if plan.GetIntent().GetBgpEnabled() {
		add(179, artifact.Listener_TCP)
	}
	for _, l := range plan.Links {
		if l.ListenPort != 0 {
			add(l.ListenPort, artifact.Listener_UDP)
		}
	}
	for _, l := range plan.ServiceTunnels {
		add(l.ListenPort, artifact.Listener_UDP)
	}
	return Reserve(ctx, tx, machine, assignment, 2, revision, list)
}
