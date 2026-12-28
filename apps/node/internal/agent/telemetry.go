package agent

import (
	"context"
	"time"

	"edge.local/platform/apps/node/internal/sysinfo"
	pb "edge.local/platform/contracts/gen/control/v1"
)

const (
	telemetryCapability = "telemetry_v1"
	telemetryInterval   = 30 * time.Second
)

// reportTelemetry is intentionally isolated from the control stream reader.
// An old server can reject ReportTelemetry without affecting heartbeats or
// configuration delivery. Samples never include paths, environment data,
// process arguments, certificates, or private keys.
func (s *store) reportTelemetry(ctx context.Context, client pb.MachineControlClient, boot []byte, session *pb.Session) {
	collector := sysinfo.NewCollector("edge-node/0.1")
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		snapshot := collector.Sample(time.Now())
		message := &pb.Telemetry{
			Session:         session,
			BootId:          boot,
			Sequence:        s.telemetrySequence.Add(1),
			SampledAtUnixMs: time.Now().UnixMilli(),
			Inventory:       inventoryMessage(snapshot.Inventory),
			Resources:       resourceMessage(snapshot.Resources),
			Health:          s.workerHealth(ctx),
		}
		callCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
		stream, err := client.ReportTelemetry(callCtx)
		if err == nil && stream.Send(message) == nil {
			_, err = stream.CloseAndRecv()
		}
		cancel()
		if ctx.Err() != nil {
			return
		}
		// The next regular sample retries after a server upgrade or reconnect.
		_ = err
		timer.Reset(telemetryInterval)
	}
}

func inventoryMessage(v sysinfo.Inventory) *pb.Inventory {
	return &pb.Inventory{
		Hostname:         v.Hostname,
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
