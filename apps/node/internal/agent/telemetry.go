package agent

import (
	"context"
	"log"
	"slices"
	"time"

	"edge.local/platform/apps/node/internal/sysinfo"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/release"
	"google.golang.org/protobuf/proto"
)

const (
	telemetryCapability = "telemetry_v1"
	telemetryInterval   = 30 * time.Second
	cacheProbeInterval  = 5 * time.Second
)

// reportTelemetry is intentionally isolated from the control stream reader.
// An old server can reject ReportTelemetry without affecting heartbeats or
// configuration delivery. Samples never include paths, environment data,
// process arguments, certificates, or private keys.
func (s *store) reportTelemetry(ctx context.Context, client pb.MachineControlClient, boot []byte, session *pb.Session, singbox114 bool) (capabilitiesChanged bool) {
	collector := sysinfo.NewCollector("edge-node/" + release.Version)
	timer := time.NewTimer(0)
	defer timer.Stop()
	var nextFull time.Time
	var previous *pb.CDNCacheStats
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		now := time.Now()
		var health []*pb.Health
		var inventory *pb.Inventory
		var resources *pb.ResourceUsage
		var cache *pb.CDNCacheStats
		if !now.Before(nextFull) {
			// On reconnect the router can return its cached pre-convergence
			// sample while it refreshes BIRD and the FIB in the background.
			if nextFull.IsZero() && s.routingDir != "" {
				nextFull = now.Add(5 * time.Second)
			} else {
				nextFull = now.Add(telemetryInterval)
			}
			snapshot := collector.Sample(now)
			inventory, resources = inventoryMessage(snapshot.Inventory), resourceMessage(snapshot.Resources)
			health = s.workerHealth(ctx)
			for _, h := range health {
				if h.Module == pb.Module_PROXY && h.Reachable && h.BuildId != "" &&
					slices.Contains(h.Features, policy.SingBox114Capability) != singbox114 {
					return true
				}
				if h.Module == pb.Module_CDN {
					cache = h.CdnCache
				}
			}
		} else {
			// A short CDN probe never initiates routing observations or a
			// full system scan. Idle caches need only the regular heartbeat.
			h := s.probeWorkerHealth(ctx, pb.Module_CDN, s.cdnDir)
			cache = h.GetCdnCache()
			if cache == nil || proto.Equal(cache, previous) {
				timer.Reset(min(cacheProbeInterval, time.Until(nextFull)))
				continue
			}
			health = []*pb.Health{h}
		}
		message := &pb.Telemetry{
			Session: session, BootId: boot, Sequence: s.telemetrySequence.Add(1),
			SampledAtUnixMs: time.Now().UnixMilli(),
			Inventory:       inventory, Resources: resources, Health: health,
		}
		callCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		stream, err := client.ReportTelemetry(callCtx)
		if err == nil {
			if err = stream.Send(message); err == nil {
				_, err = stream.CloseAndRecv()
			}
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			previous = cache
		} else {
			log.Print("telemetry report failed, retrying on next sample")
		}
		delay := time.Until(nextFull)
		if s.cdnDir != "" && previous != nil {
			delay = min(cacheProbeInterval, delay)
		}
		timer.Reset(delay)
	}
}

func inventoryMessage(v sysinfo.Inventory) *pb.Inventory {
	return &pb.Inventory{
		Hostname: v.Hostname, Network: networkInventory(),
		Os:               v.OS,
		Arch:             v.Arch,
		AgentVersion:     v.AgentVersion,
		LogicalCpus:      v.LogicalCPUs,
		CpuModel:         v.CPUModel,
		MemoryTotalBytes: v.MemoryTotal,
		DiskTotalBytes:   v.DiskTotal,
	}
}

func resourceMessage(v sysinfo.Resources) *pb.ResourceUsage {
	return &pb.ResourceUsage{
		CpuMillis:            v.CPUMillis,
		MemoryUsedBytes:      v.MemoryUsed,
		MemoryAvailableBytes: v.MemoryAvailable,
		DiskUsedBytes:        v.DiskUsed,
		DiskAvailableBytes:   v.DiskAvailable,
		OpenFds:              v.OpenFDs,
		Load1Milli:           v.Load1Milli,
		Load5Milli:           v.Load5Milli,
		Load15Milli:          v.Load15Milli,
	}
}
