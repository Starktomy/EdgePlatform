package machinestream

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func telemetrySample(session *pb.Session, boot []byte, sequence uint64) *pb.Telemetry {
	now := time.Now().UnixMilli()
	cdnTarget := &pb.Target{Module: pb.Module_CDN, ResourceId: random(16), AssignmentId: random(16)}
	return &pb.Telemetry{
		Session:         session,
		BootId:          boot,
		Sequence:        sequence,
		SampledAtUnixMs: now,
		Inventory: &pb.Inventory{Hostname: "edge-test", Os: "linux", Arch: "amd64",
			AgentVersion: "edge-node/0.1", LogicalCpus: 4, CpuModel: "test cpu",
			MemoryTotalBytes: 4096, DiskTotalBytes: 8192},
		Resources: &pb.ResourceUsage{CpuMillis: 500, MemoryUsedBytes: 1024, MemoryAvailableBytes: 3072,
			DiskUsedBytes: 2048, DiskAvailableBytes: 6144, OpenFds: 42,
			Load1Milli: 100, Load5Milli: 200, Load15Milli: 300},
		Health: []*pb.Health{
			{Module: pb.Module_CDN, Reachable: true, Ready: true, BuildId: "edge-cdn-test",
				Features: []string{"cdn_https_v1", "http2"}, Active: &pb.Version{Target: cdnTarget, Revision: 2, ContentSha256: random(32)},
				LastProbeUnixMs: now},
			{Module: pb.Module_PROXY, Reachable: true, Ready: false, BuildId: "forward-test",
				Features: []string{"http", "socks5"}, ReasonCode: "not_serving", LastProbeUnixMs: now},
		},
	}
}

func TestTelemetryValidation(t *testing.T) {
	boot := random(16)
	if err := validateTelemetry(telemetrySample(&pb.Session{SessionId: random(16), Epoch: 1}, boot, 1)); err != nil {
		t.Fatal(err)
	}
	healthOnly := &pb.Telemetry{BootId: boot, Sequence: 1, SampledAtUnixMs: time.Now().UnixMilli()}
	if err := validateTelemetry(healthOnly); err != nil {
		t.Fatalf("old health-only client rejected: %v", err)
	}
	mutate := []func(*pb.Telemetry){
		func(v *pb.Telemetry) {
			v.Inventory.Network = &pb.NetworkInventory{Interfaces: []*pb.NetworkInterface{{Name: "eth0", Addresses: []string{"invalid"}}}}
		},
		func(v *pb.Telemetry) {
			v.Inventory.Network = &pb.NetworkInventory{Sockets: []*pb.ListeningSocket{{Transport: "tcp", Address: "127.0.0.1", Port: 65536}}}
		},
		func(v *pb.Telemetry) { v.Health[0].CdnCache = &pb.CDNCacheStats{MemoryBytes: 100} },
		func(v *pb.Telemetry) {
			v.Health[0].CdnCache = &pb.CDNCacheStats{DiskLimit: 1024, DiskBytes: 900, DiskPendingBytes: 128}
		},
		func(v *pb.Telemetry) { v.Health[1].CdnCache = &pb.CDNCacheStats{} },
		func(v *pb.Telemetry) { v.Session = nil },
		func(v *pb.Telemetry) { v.Session.SessionId = random(15) },
		func(v *pb.Telemetry) { v.Session.Epoch = 0 },
		func(v *pb.Telemetry) { v.Session.ProtoReflect().SetUnknown([]byte{0x18, 1}) },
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
		func(v *pb.Telemetry) { v.Health[0].Module = pb.Module_ROUTING },
		func(v *pb.Telemetry) { v.Health[1].Module = pb.Module_CDN },
		func(v *pb.Telemetry) { v.Health[0].Active = nil },
		func(v *pb.Telemetry) { v.Health[0].Reachable = false },
		func(v *pb.Telemetry) { v.Health[0].ReasonCode = "bad reason" },
		func(v *pb.Telemetry) { v.Health[0].BuildId = strings.Repeat("x", 129) },
		func(v *pb.Telemetry) { v.Health[0].Features = make([]string, 17) },
		func(v *pb.Telemetry) { v.Health[0].Features = []string{"cdn_https_v1", "cdn_https_v1"} },
		func(v *pb.Telemetry) { v.Health[0].LastProbeUnixMs = time.Now().Add(-10 * time.Minute).UnixMilli() },
		func(v *pb.Telemetry) { v.Health[0].Active.Target.Module = pb.Module_PROXY },
		func(v *pb.Telemetry) {
			v.Health = []*pb.Health{{Active: &pb.Version{Target: &pb.Target{Module: pb.Module_CDN,
				ResourceId: random(16)[:15], AssignmentId: random(16)}, Revision: 1, ContentSha256: random(32)}}}
		},
	}
	for i, change := range mutate {
		msg := telemetrySample(&pb.Session{SessionId: random(16), Epoch: 1}, boot, 1)
		change(msg)
		if err := validateTelemetry(msg); err == nil {
			t.Fatalf("invalid telemetry case %d accepted", i)
		}
	}
}

func TestTelemetryBindingDeduplicationAndCapabilities(t *testing.T) {
	f := newFixture(t)
	s := New(f.db, random(16), []string{"test"}, 2*time.Second, 30*time.Second)
	active, err := s.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	boot := random(16)
	first := telemetrySample(active.wire, boot, 1)
	first.Inventory.Network = &pb.NetworkInventory{Interfaces: []*pb.NetworkInterface{{Name: "eth0", Mtu: 1500, Addresses: []string{"2001:db8::1/128"}}}}
	seen, err := s.ReportTelemetry(f.ctx, f.machine, f.cert, first)
	must(t, err)
	if seen != 1 {
		t.Fatalf("sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_network_inventory WHERE machine_id=? AND session_epoch=?", f.machine, active.wire.Epoch)
	f.count(1, "SELECT COUNT(*) FROM machine_inventory")
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
	f.count(2, "SELECT COUNT(*) FROM machine_worker_health")
	var build string
	var reachable, ready bool
	var features []byte
	var revision, reason string
	must(t, f.db.QueryRowContext(f.ctx, `SELECT build_id,reachable,ready,features,
 COALESCE(CAST(active_revision AS CHAR),''),reason_code FROM machine_worker_health WHERE module=3`).
		Scan(&build, &reachable, &ready, &features, &revision, &reason))
	var featureList []string
	must(t, json.Unmarshal(features, &featureList))
	if build != "edge-cdn-test" || !reachable || !ready || len(featureList) != 2 || revision != "2" || reason != "" {
		t.Fatalf("worker health row: build=%q reachable=%v ready=%v features=%v revision=%q reason=%q",
			build, reachable, ready, featureList, revision, reason)
	}
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, first)
	must(t, err)
	if seen != 1 {
		t.Fatalf("duplicate sequence changed to %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
	second := telemetrySample(active.wire, boot, 2)
	second.SampledAtUnixMs += 1000
	prev := telemetrySample(active.wire, boot, 1)
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, second)
	must(t, err)
	f.count(0, "SELECT COUNT(*) FROM machine_network_inventory")
	if seen != 2 {
		t.Fatalf("new sequence = %d", seen)
	}
	third := telemetrySample(active.wire, boot, 3)
	third.SampledAtUnixMs += 2000
	third.Health = third.Health[:1]
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, third)
	must(t, err)
	if seen != 3 {
		t.Fatalf("changed health sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_worker_health")
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, &pb.Telemetry{
		BootId: boot, Sequence: 4, SampledAtUnixMs: time.Now().UnixMilli(),
		Health: []*pb.Health{{Module: pb.Module_PROXY, Reachable: false, ReasonCode: "worker_unavailable",
			LastProbeUnixMs: time.Now().UnixMilli()}},
	})
	must(t, err)
	if seen != 4 {
		t.Fatalf("health-only sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_worker_health")
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, prev)
	must(t, err)
	if seen != 3 {
		t.Fatalf("stale sequence acknowledgment = %d", seen)
	}
	f.count(3, "SELECT COUNT(*) FROM capacity_samples")

	// A different boot resets the sequence namespace and replaces only the
	// latest inventory. Historical samples remain available for observation.
	rebooted := telemetrySample(active.wire, random(16), 1)
	rebooted.SampledAtUnixMs = third.SampledAtUnixMs + 1000
	seen, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, rebooted)
	must(t, err)
	if seen != 1 {
		t.Fatalf("reboot sequence = %d", seen)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_inventory")
	f.count(4, "SELECT COUNT(*) FROM capacity_samples")

	_, err = s.ReportTelemetry(f.ctx, random(16), f.cert, telemetrySample(active.wire, boot, 3))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong machine accepted: %v", err)
	}
	_, err = s.ReportTelemetry(f.ctx, f.machine, random(32), telemetrySample(active.wire, boot, 3))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong certificate accepted: %v", err)
	}

	err = s.saveCapabilities(f.ctx, active, []string{"unknown", "telemetry_v1", "proxy_forward_v1", "cdn_https_v1", "link_probe", "link_probe"})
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
	_, err = s.ReportTelemetry(f.ctx, f.machine, f.cert, telemetrySample(active.wire, random(16), 1))
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked certificate accepted: %v", err)
	}
}

func TestTelemetrySamplesRemainBounded(t *testing.T) {
	f := newFixture(t)
	s := New(f.db, random(16), []string{"test"}, 2*time.Second, 30*time.Second)
	active, err := s.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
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
	msg := telemetrySample(active.wire, random(16), 1)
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

func TestTelemetryAndHelloFollowControlLease(t *testing.T) {
	f := newFixture(t)
	a := New(f.db, random(16), []string{"a", "b"}, 2*time.Second, 30*time.Second)
	b := New(f.db, random(16), []string{"a", "b"}, 2*time.Second, 30*time.Second)
	old, err := a.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	late := telemetrySample(old.wire, random(16), 3)
	late.Inventory.Hostname = "superseded"
	cur, err := b.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	must(t, b.saveCapabilities(f.ctx, cur, []string{"link_probe"}))
	if err := a.saveCapabilities(f.ctx, old, []string{"routing_bird_v1"}); status.Code(err) != codes.Aborted {
		t.Fatalf("stale Hello result = %v", err)
	}
	f.count(1, `SELECT COUNT(*) FROM machines WHERE id=? AND capabilities='["link_probe"]'`, f.machine)
	fresh := telemetrySample(cur.wire, random(16), 1)
	_, err = b.ReportTelemetry(f.ctx, f.machine, f.cert, fresh)
	must(t, err)
	late.SampledAtUnixMs = fresh.SampledAtUnixMs + 1
	late.Health = nil
	rejected := func(s *Service, sess *pb.Session) {
		t.Helper()
		late.Session = sess
		if seen, err := s.ReportTelemetry(f.ctx, f.machine, f.cert, late); seen != 0 || status.Code(err) != codes.Unauthenticated {
			t.Fatalf("obsolete or mismatched session returned %d, %v", seen, err)
		}
	}
	rejected(a, old.wire)
	rejected(b, old.wire)
	rejected(a, cur.wire)
	rejected(b, &pb.Session{SessionId: cur.wire.SessionId, Epoch: old.wire.Epoch})
	rejected(b, &pb.Session{SessionId: old.wire.SessionId, Epoch: cur.wire.Epoch})
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE machine_id=?", f.machine)
	rejected(b, cur.wire)
	f.count(1, "SELECT COUNT(*) FROM machine_inventory WHERE hostname='edge-test' AND boot_id=?", fresh.BootId)
	f.count(2, "SELECT COUNT(*) FROM machine_worker_health")
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
}

func TestCacheUpdateRequiresSessionAndInventoryAndPreservesOtherWorkers(t *testing.T) {
	f := newFixture(t)
	s := New(f.db, random(16), []string{"test"}, 2*time.Second, 30*time.Second)
	active, err := s.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	boot := random(16)
	first := telemetrySample(active.wire, boot, 1)
	msg := telemetrySample(active.wire, boot, 2)
	msg.Inventory, msg.Resources = nil, nil
	msg.SampledAtUnixMs += 1000
	msg.Health = msg.Health[:1]
	msg.Health[0].CdnCache = &pb.CDNCacheStats{DiskHits: 8}
	report := func(m *pb.Telemetry) error {
		_, err := s.ReportTelemetry(f.ctx, f.machine, f.cert, m)
		return err
	}
	if report(msg) == nil {
		t.Fatal("cache-only sample established the machine inventory")
	}
	must(t, report(first))
	msg.Session = nil
	if report(msg) == nil {
		t.Fatal("cache-only sample accepted without a session")
	}
	msg.Session = active.wire
	must(t, report(msg))
	msg.Health[0].CdnCache.DiskHits = 1
	must(t, report(msg))
	f.count(1, "SELECT COUNT(*) FROM capacity_samples")
	f.count(1, "SELECT COUNT(*) FROM machine_inventory WHERE sequence=2")
	f.count(2, "SELECT COUNT(*) FROM machine_worker_health")
	f.count(1, "SELECT COUNT(*) FROM machine_worker_health WHERE module=3 AND JSON_VALUE(cdn_cache,'$.disk_hits')=8")
	msg.Sequence++
	msg.BootId = random(16)
	if report(msg) == nil {
		t.Fatal("cache sample with stale boot accepted")
	}
}

func TestDegradedRoutingCanReportPeers(t *testing.T) {
	h := telemetrySample(nil, nil, 1).Health[0]
	h.Module = pb.Module_ROUTING
	h.Active.Target.Module = h.Module
	h.BirdFibCount, h.KernelFibCount = 51, 49
	h.RoutingPeers = []*pb.RoutingPeerSample{{PeerId: random(16), State: "established", KernelExportedCount: 51}}
	h.Ready = false
	if err := validateHealth(h, time.Now(), map[pb.Module]bool{}); err != nil {
		t.Fatal(err)
	}
	h.Ready = true
	if validateHealth(h, time.Now(), map[pb.Module]bool{}) == nil {
		t.Fatal("accepted ready with mismatched FIB")
	}
}
