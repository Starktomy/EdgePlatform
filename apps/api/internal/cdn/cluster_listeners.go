package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	"google.golang.org/protobuf/proto"
)

func planListeners(plan *artifact.CDNPlan) ([]string, error) {
	values := make([]string, 0, len(plan.GetListeners()))
	for _, l := range plan.GetListeners() {
		a, ok := netip.AddrFromSlice(l.GetAddress())
		if !ok || l.Port == 0 || l.Port > 65535 || l.Transport != artifact.Listener_TCP || l.Ipv6Only {
			return nil, ErrConflict
		}
		values = append(values, netip.AddrPortFrom(a.Unmap(), uint16(l.Port)).String())
	}
	return normalizeListeners(values)
}

func clusterListeners(values []string) []*artifact.Listener {
	result := make([]*artifact.Listener, 0, len(values))
	for _, value := range values {
		a := parseListener(value)
		result = append(result, &artifact.Listener{Address: a.Addr().AsSlice(), Port: uint32(a.Port()), Transport: artifact.Listener_TCP})
	}
	return result
}

// Verify the complete common listener group on every release path including
// renewals and cache jobs. A placement never inherits another site's VIP.
func verifyClusterListeners(ctx context.Context, tx *sql.Tx, machine []byte, plan *artifact.CDNPlan) error {
	values, err := planListeners(plan)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(p.site_id)),d.approval FROM cdn_placements p
 JOIN cdn_distributions d ON d.site_id=p.site_id
 WHERE p.machine_id=? AND (p.manual_source=FALSE OR EXISTS (SELECT 1 FROM cdn_placement_clusters pc WHERE pc.placement_id=p.id))`, machine)
	if err != nil {
		return err
	}
	defer rows.Close()
	groups := map[string]bool{}
	for rows.Next() {
		var site string
		var raw []byte
		if err = rows.Scan(&site, &raw); err != nil {
			return err
		}
		var a clusterApproval
		if json.Unmarshal(raw, &a) != nil {
			return ErrConflict
		}
		for _, target := range a.Targets {
			if target.MachineID == hex.EncodeToString(machine) && slices.Equal(values, target.Listeners) {
				groups[site] = true
				break
			}
		}
		if !groups[site] {
			return ruleError("cluster_listener_conflict", "该节点的监听与已批准集群入口不一致", ErrConflict)
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(values) > 1 {
		for _, site := range plan.Sites {
			if !groups[hex.EncodeToString(site.Id)] {
				return ruleError("cluster_listener_missing", "多入口机器上的每个站点都必须明确授权完整监听集合", ErrConflict)
			}
		}
	}
	return nil
}

func currentListeners(ctx context.Context, tx *sql.Tx, machine string) ([]string, error) {
	var raw []byte
	err := tx.QueryRowContext(ctx, `SELECT cdn_manifest FROM cdn_releases WHERE machine_id=UNHEX(?) AND cdn_manifest IS NOT NULL
 AND (verified IS NULL OR verified=TRUE) ORDER BY revision DESC LIMIT 1`, machine).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m artifact.Manifest
	if proto.Unmarshal(raw, &m) != nil {
		return nil, ErrConflict
	}
	return planListeners(m.GetCdn())
}
