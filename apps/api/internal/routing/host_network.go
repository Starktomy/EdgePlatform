package routing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/netpolicy"
)

type HostAddress struct {
	Address         string `json:"address"`
	Prefix          string `json:"prefix"`
	Mode            string `json:"mode"`
	Device          string `json:"device,omitempty"`
	MaskBits        uint32 `json:"mask_bits,omitempty"`
	NextHop         string `json:"next_hop,omitempty"`
	Backend         string `json:"backend_machine_id,omitempty"`
	ProbePort       uint32 `json:"probe_port,omitempty"`
	AnycastGroup    string `json:"anycast_group,omitempty"`
	AuthorizationID string `json:"authorization_id"`
}

func (a HostAddress) manifest() *artifact.HostAddress {
	return &artifact.HostAddress{Address: a.Address, Prefix: a.Prefix, Mode: a.Mode, Device: a.Device,
		NextHop: a.NextHop, BackendMachineId: mustHex(a.Backend), MaskBits: a.MaskBits,
		ProbePort: a.ProbePort, AnycastGroup: a.AnycastGroup, AuthorizationId: mustHex(a.AuthorizationID)}
}

func validateHostConfig(c Config) error {
	if len(c.HostAddresses) > 64 || len(c.HostAddresses) > 0 && (!c.HostNetwork || !c.Enabled) {
		return ErrInvalid
	}
	if c.HostNetwork && !c.BGPEnabled && (len(c.OriginPrefixes) > 0 || c.FIBMode != "none") {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, a := range c.HostAddresses {
		if !validID(a.AuthorizationID) || a.Backend != "" && !validID(a.Backend) ||
			!netpolicy.ValidateHostAddress(a.manifest()) || seen[a.Address] {
			return ErrInvalid
		}
		seen[a.Address] = true
		// A backend may be prepared before a VIP goes live. Once this
		// machine originates it, the probe and an explicit export are mandatory.
		for _, raw := range c.OriginPrefixes {
			p, _ := netip.ParsePrefix(raw)
			if !p.Contains(netip.MustParseAddr(a.Address)) {
				continue
			}
			if raw != a.Prefix || a.ProbePort == 0 || !hasExport(c.Peers, raw) {
				return ErrInvalid
			}
		}
		for _, peer := range c.Peers {
			if a.Address == peer.PeerIP || a.Address == peer.LocalIP || a.NextHop == peer.PeerIP {
				return ErrInvalid
			}
		}
	}
	return nil
}

func hasExport(peers []PeerConfig, prefix string) bool {
	for _, peer := range peers {
		if slices.Contains(peer.ExportPrefixes, prefix) {
			return true
		}
	}
	return false
}

// Rebuild the authorization deadline at every compilation. It is part of
// the approval digest, so a changed authorization invalidates the review.
func hostPlanTx(ctx context.Context, tx *sql.Tx, planID, machine []byte, c Config, plan *artifact.RouterPlan) error {
	if !c.HostNetwork {
		return nil
	}
	if err := validateHostConfig(c); err != nil {
		return err
	}
	plan.Intent.Engine = control.RoutingIntent_HOST_NETWORK_V1
	for _, item := range c.HostAddresses {
		a := item.manifest()
		var raw []byte
		var bits, maxLen uint32
		err := tx.QueryRowContext(ctx, `SELECT prefix,prefix_len,max_len,FLOOR(UNIX_TIMESTAMP(expires_at))
 FROM prefix_authorizations WHERE id=? AND origin_asn=? AND expires_at>UTC_TIMESTAMP(6)`, a.AuthorizationId, c.LocalASN).
			Scan(&raw, &bits, &maxLen, &a.ExpiresUnix)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		base, ok := netip.AddrFromSlice(raw)
		p := netip.MustParsePrefix(a.Prefix)
		if !ok || !netip.PrefixFrom(base, int(bits)).Contains(p.Addr()) || uint32(p.Bits()) < bits || uint32(p.Bits()) > maxLen ||
			bytes.Equal(machine, a.BackendMachineId) {
			return ErrConflict
		}
		plan.HostAddresses = append(plan.HostAddresses, a)
	}
	return loadServiceTunnels(ctx, tx, planID, plan)
}

func hostWorkerKey(ctx context.Context, tx *sql.Tx, machine []byte) ([]byte, error) {
	var features []byte
	err := tx.QueryRowContext(ctx, `SELECT h.features FROM machine_worker_health h
 JOIN machines m ON m.id=h.machine_id AND m.lifecycle='online'
 WHERE h.machine_id=? AND h.module=2 AND h.reachable=1
 AND h.updated_at>UTC_TIMESTAMP(6)-INTERVAL 90 SECOND
 AND JSON_CONTAINS(m.capabilities,JSON_QUOTE('host_network_v1'))`, machine).Scan(&features)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	var flags []string
	if json.Unmarshal(features, &flags) != nil || !slices.Contains(flags, netpolicy.HostCapability) {
		return nil, ErrConflict
	}
	var public []byte
	for _, flag := range flags {
		if raw, ok := strings.CutPrefix(flag, netpolicy.PublicKeyFeature); ok {
			if public != nil {
				return nil, ErrConflict
			}
			public, err = base64.RawURLEncoding.DecodeString(raw)
			if err != nil || len(public) != 32 || bytes.Equal(public, make([]byte, 32)) {
				return nil, ErrConflict
			}
		}
	}
	if public == nil {
		return nil, ErrConflict
	}
	return public, nil
}

// An approved rollback can intentionally remove managed bindings. Carry the
// current opt-in forward so an old untyped snapshot cannot silently remove
// them without the reviewer seeing an explicit empty host plan.
func preserveHostRollback(ctx context.Context, tx *sql.Tx, machine []byte, target *Config) error {
	if target.HostNetwork {
		return nil
	}
	var managed bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM assignments a
 JOIN routing_releases r ON r.assignment_id=a.id AND r.revision IN (a.active_rev,a.desired_rev)
 JOIN routing_plan_specs ps ON ps.change_id=r.change_id
 WHERE a.machine_id=? AND a.module=2 AND a.retired_at IS NULL AND JSON_VALUE(ps.summary,'$.host_network')=1)`, machine).Scan(&managed); err != nil {
		return err
	}
	if managed {
		target.HostNetwork = true
		if !target.BGPEnabled {
			if len(target.OriginPrefixes) != 0 {
				return ErrConflict
			}
			target.FIBMode = "none"
		}
	}
	return nil
}
