package machinestream

import (
	"encoding/json"
	"testing"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func telemetrySample(boot []byte, sequence uint64) *pb.Telemetry {
	return &pb.Telemetry{
		BootId:          boot,
		Sequence:        sequence,
		SampledAtUnixMs: time.Now().UnixMilli(),
		Inventory: &pb.Inventory{Hostname: "edge-test", Os: "linux", Arch: "amd64",
			AgentVersion: "edge-node/0.1", LogicalCpus: 4, CpuModel: "test cpu",
			MemoryTotalBytes: 4096, DiskTotalBytes: 8192},
		Resources: &pb.ResourceUsage{CpuMillis: 500, MemoryUsedBytes: 1024, MemoryAvailableBytes: 3072,
			DiskUsedBytes: 2048, DiskAvailableBytes: 6144, OpenFds: 42,
			Load1Milli: 100, Load5Milli: 200, Load15Milli: 300},
	}
}

func TestTelemetryValidation(t *testing.T) {
	boot := random(16)
	if err := validateTelemetry(telemetrySample(boot, 1)); err != nil {
		t.Fatal(err)
	}
	healthOnly := &pb.Telemetry{BootId: boot, Sequence: 1, SampledAtUnixMs: time.Now().UnixMilli()}
	if err := validateTelemetry(healthOnly); err != nil {
		t.Fatalf("old health-only client rejected: %v", err)
	}
	mutate := []func(*pb.Telemetry){
		func(v *pb.Telemetry) { v.BootId = boot[:15] },
		func(v *pb.Telemetry) { v.Sequence = 0 },
		func(v *pb.Telemetry) { v.SampledAtUnixMs = time.Now().Add(-10 * time.Minute).UnixMilli() },
		func(v *pb.Telemetry) { v.Inventory.LogicalCpus = 0 },
		func(v *pb.Telemetry) { v.Inventory.LogicalCpus = 5000 },
		func(v *pb.Telemetry) { v.Inventory.Hostname = " leading" },
		func(v *pb.Telemetry) { v.Inventory.Hostname = "bad\x00name" },
		func(v *pb.Telemetry) { v.Inventory.MemoryTotalBytes = 1 << 61 },
		func(v *pb.Telemetry) { v.Resources.CpuMillis = 4001 },
		func(v *pb.Telemetry) { v.Resources.MemoryUsedBytes = 5000 },
		func(v *pb.Telemetry) { v.Resources.OpenFds = 100_000_001 },
		func(v *pb.Telemetry) { v.Resources.Load1Milli = 1_000_001 },
		func(v *pb.Telemetry) { v.Inventory = nil },
		func(v *pb.Telemetry) { v.Resources = nil },
		func(v *pb.Telemetry) {
			v.Health = []*pb.Health{{Active: &pb.Version{Target: &pb.Target{Module: pb.Module_CDN,
				ResourceId: random(16)[:15], AssignmentId: random(16)}, Revision: 1, ContentSha256: random(32)}}}
		},
	}
	for i, change := range mutate {
		msg := telemetrySample(boot, 1)
		change(msg)
		if err := validateTelemetry(msg); err == nil {
			t.Fatalf("invalid telemetry case %d accepted", i)
		}
	}
}

func TestTelemetryBindingDeduplicationAndCapabilities(t *testing.T) {
	f := newFixture(t)
	s := New(f.db, random(16), []string{"test"}, 2*time.Second, 30*time.Second)
	boot := random(16)
	first := telemetrySample(boot, 1)
	seen, err := s.ReportTelemetry(f.ctx, f.machine, f.cert, first)
	must(t, err)
	if seen != 1 {
		t.Fatalf("sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_inventory")
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, first)
	must(t, err)
	if seen != 1 {
		t.Fatalf("duplicate sequence changed to %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
	second := telemetrySample(boot, 2)
	second.SampledAtUnixMs += 1000
	prev := telemetrySample(boot, 1)
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, second)
	must(t, err)
	if seen != 2 {
		t.Fatalf("new sequence = %d", seen)
	}
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, prev)
	must(t, err)
	if seen != 2 {
		t.Fatalf("stale sequence acknowledgment = %d", seen)
	}
	f.count(2, "SELECT COUNT(*) FROM capacity_samples")

	// A different boot resets the sequence namespace and replaces only the
	// latest inventory. Historical samples remain available for observation.
	rebooted := telemetrySample(random(16), 1)
	rebooted.SampledAtUnixMs += 2000
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, rebooted)
	must(t, err)
	if seen != 1 {
		t.Fatalf("reboot sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_inventory")
	f.count(3, "SELECT COUNT(*) FROM capacity_samples")

	_, err = s.ReportTelemetry(f.ctx, random(16), f.cert, telemetrySample(boot, 3))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong machine accepted: %v", err)
	}
	_, err = s.ReportTelemetry(f.ctx, f.machine, random(32), telemetrySample(boot, 3))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong certificate accepted: %v", err)
	}

	err = s.saveCapabilities(f.ctx, f.machine, []string{"unknown", "telemetry_v1", "proxy_forward_v1", "cdn_https_v1", "link_probe", "link_probe"})
	must(t, err)
	var raw []byte
	must(t, f.db.QueryRowContext(f.ctx, "SELECT capabilities FROM machines WHERE id=?", f.machine).Scan(&raw))
	var capabilities []string
	must(t, json.Unmarshal(raw, &capabilities))
	want := []string{"cdn_https_v1", "proxy_forward_v1", "link_probe", "telemetry_v1"}
	if len(capabilities) != len(want) {
		t.Fatalf("capabilities = %v", capabilities)
	}
	for i := range want {
		if capabilities[i] != want[i] {
			t.Fatalf("capabilities = %v", capabilities)
		}
	}

	f.exec("UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6) WHERE cert_digest=?", f.cert)
	_, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, telemetrySample(random(16), 1))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked certificate accepted: %v", err)
	}
}

func TestTelemetrySamplesRemainBounded(t *testing.T) {
	f := newFixture(t)
	s := New(f.db, random(16), []string{"test"}, 2*time.Second, 30*time.Second)
	tx, err := f.db.BeginTx(f.ctx, nil)
	must(t, err)
	for i := 0; i < telemetryMaxSample; i++ {
		id := random(16)
		at := time.Now().UTC().Add(-time.Duration(telemetryMaxSample-i) * time.Second)
		_, err = tx.ExecContext(f.ctx, `INSERT INTO capacity_samples
 (id,machine_id,sampled_at,cpu_millis,ram_bytes,disk_bytes,open_fds) VALUES(?,?,?,?,?,?,?)`,
			id, f.machine, at, 1, 2, 3, 4)
		must(t, err)
	}
	must(t, tx.Commit())
	msg := telemetrySample(random(16), 1)
	msg.SampledAtUnixMs = time.Now().UnixMilli()
	_, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, msg)
	must(t, err)
	f.count(telemetryMaxSample, "SELECT COUNT(*) FROM capacity_samples")
	var oldest []byte
	must(t, f.db.QueryRowContext(f.ctx, `SELECT id FROM capacity_samples ORDER BY sampled_at LIMIT 1`).Scan(&oldest))
	if len(oldest) != 16 {
		t.Fatal("missing oldest sample")
	}
}
