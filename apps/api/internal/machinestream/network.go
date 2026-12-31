package machinestream

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strings"

	"edge.local/platform/apps/api/internal/machineresources"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func validNetwork(n *pb.NetworkInventory) bool {
	if n == nil {
		return true
	}
	if len(n.Interfaces) > 64 || len(n.Sockets) > 512 || len(n.ProtoReflect().GetUnknown()) != 0 || proto.Size(n) > 300<<10 {
		return false
	}
	seen := map[string]bool{}
	for _, i := range n.Interfaces {
		if i == nil || len(i.ProtoReflect().GetUnknown()) != 0 || !validTelemetryText(i.Name, 64, true) || strings.ContainsAny(i.Name, "/\\") || i.Name == "." || i.Name == ".." || seen[i.Name] || i.Mtu > 1<<24 || len(i.Addresses) > 64 {
			return false
		}
		seen[i.Name] = true
		for _, addr := range i.Addresses {
			ip, err := netip.ParsePrefix(addr)
			if err != nil || ip.Addr().Is4In6() || ip.String() != addr {
				return false
			}
		}
	}
	for _, s := range n.Sockets {
		if s == nil || len(s.ProtoReflect().GetUnknown()) != 0 || s.Port == 0 || s.Port > 65535 || s.Transport != "tcp" && s.Transport != "udp" {
			return false
		}
		ip, e := netip.ParseAddr(s.Address)
		if e != nil || ip.Is4In6() || ip.Zone() != "" || ip.String() != s.Address {
			return false
		}
	}
	return true
}

func persistNetwork(ctx context.Context, tx *sql.Tx, machine []byte, epoch uint64, n *pb.NetworkInventory) error {
	if n == nil {
		_, err := tx.ExecContext(ctx, "DELETE FROM machine_network_inventory WHERE machine_id=?", machine)
		return err
	}
	data, err := json.Marshal(n)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_network_inventory(machine_id,session_epoch,snapshot,received_at)
 VALUES(?,?,?,UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE session_epoch=VALUES(session_epoch),
 snapshot=VALUES(snapshot),received_at=VALUES(received_at)`, machine, epoch, data)
	if err != nil || n.Incomplete {
		return err
	}
	return machineresources.ReapStoppedProxy(ctx, tx, machine)
}
