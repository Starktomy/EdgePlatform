package routing

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
)

// Read a bounded protocol summary, never dump a full routing table on a heartbeat.
func (s BIRDSpeaker) observe(ctx context.Context, peers []*artifact.Peer) ([]*pb.RoutingPeerSample, error) {
	samples, _, err := s.observeWithKernel(ctx, peers)
	return samples, err
}

func (s BIRDSpeaker) observeWithKernel(ctx context.Context, peers []*artifact.Peer) ([]*pb.RoutingPeerSample, uint64, error) {
	raw, err := s.command(ctx, s.Client, "-s", s.Socket, "show protocols all")
	if err != nil || len(raw) > 2<<20 {
		return nil, 0, fmt.Errorf("cannot read BIRD protocol summary")
	}
	known := make(map[string]*pb.RoutingPeerSample, len(peers))
	samples := make([]*pb.RoutingPeerSample, 0, len(peers))
	for _, peer := range peers {
		addr, ok := netip.AddrFromSlice(peer.RemoteIp)
		if !ok || len(peer.Id) != 16 {
			return nil, 0, fmt.Errorf("invalid BIRD peer identity")
		}
		item := &pb.RoutingPeerSample{PeerId: peer.Id, State: "unknown"}
		samples = append(samples, item)
		known[birdPeerName(addr)] = item
	}
	var current *pb.RoutingPeerSample
	var kernel bool
	var exportedTotal uint64
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			current = nil
			kernel = (fields[0] == "edge_kernel4" || fields[0] == "edge_kernel6") && fields[1] == "Kernel"
			if fields[1] == "BGP" {
				current = known[fields[0]]
				if current != nil {
					seen[fields[0]] = true
				}
			}
			continue
		}
		if current != nil && len(fields) == 3 && fields[0] == "BGP" && fields[1] == "state:" {
			switch state := strings.ToLower(fields[2]); state {
			case "idle", "connect", "active", "opensent", "openconfirm", "established", "close":
				current.State = state
			}
		}
		if fields[0] == "Routes:" && (kernel || current != nil) {
			var imported, exported uint64
			var seenImported, seenExported bool
			rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Routes:"))
			for _, part := range strings.Split(rest, ",") {
				kv := strings.Fields(strings.TrimSpace(part))
				if len(kv) != 2 {
					continue
				}
				n, convErr := strconv.ParseUint(kv[0], 10, 64)
				if convErr != nil {
					continue
				}
				switch kv[1] {
				case "imported":
					imported, seenImported = n, true
				case "exported":
					exported, seenExported = n, true
				}
			}
			if !seenImported || !seenExported {
				return nil, 0, fmt.Errorf("unexpected BIRD counters")
			}
			if kernel {
				exportedTotal += exported
			} else {
				current.AcceptedCount = imported
				current.ExportedCount = exported
			}
		}
	}
	if len(seen) != len(peers) {
		return nil, 0, fmt.Errorf("BIRD protocol missing")
	}
	for _, item := range samples {
		item.KernelExportedCount = exportedTotal
	}
	return samples, exportedTotal, nil
}
