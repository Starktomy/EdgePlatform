package singbox

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestTrackerEnforcesPerAccountConnectionAndDeviceLimits(t *testing.T) {
	tracker := NewTracker()
	tracker.SetAliases(map[aliasKey]string{{user: "login"}: "user"})
	tracker.SetPolicies(
		map[string]limits.Policy{"user": {MaxConnections: 1, MaxDevices: 1}},
		map[string]string{"user": "account"},
	)
	client, peer := net.Pipe()
	defer peer.Close()
	first := tracker.RoutedConnection(context.Background(), client,
		adapter.InboundContext{User: "login", Source: M.ParseSocksaddr("192.0.2.1:1234")}, nil, nil)
	if stats := tracker.Stats("user"); stats.Active != 1 {
		t.Fatalf("active after first connection = %d", stats.Active)
	}

	client2, peer2 := net.Pipe()
	defer peer2.Close()
	second := tracker.RoutedConnection(context.Background(), client2,
		adapter.InboundContext{User: "login", Source: M.ParseSocksaddr("192.0.2.1:2345")}, nil, nil)
	if _, err := second.Write([]byte("x")); !errors.Is(err, limits.ErrConnectionLimit) {
		t.Fatalf("over-limit write error = %v", err)
	}
	if stats := tracker.Stats("user"); stats.Active != 1 {
		t.Fatalf("rejected connection changed active = %d", stats.Active)
	}
	_ = first.Close()
	if stats := tracker.Stats("user"); stats.Active != 0 {
		t.Fatalf("active after close = %d", stats.Active)
	}

	client3, peer3 := net.Pipe()
	defer peer3.Close()
	third := tracker.RoutedConnection(context.Background(), client3,
		adapter.InboundContext{User: "login", Source: M.ParseSocksaddr("192.0.2.2:1234")}, nil, nil)
	_ = third.Close()
}

func TestParseConfigCarriesCommercialControlIDs(t *testing.T) {
	dir := t.TempDir()
	cfg, fingerprint, _ := testConfig(t, dir, freePort(t), true)
	target := netipAddrPortFromPort(freePort(t))
	plan := buildPlanForTest(t, cfg, fingerprint)
	policyID := []byte("0123456789abcdef")
	egressID := []byte("fedcba9876543210")
	plan.Access.Upsert[0].AccessPolicyId = policyID
	plan.EgressPolicyRef = egressID
	parsed, err := ParseConfig(plan, plan.Access.AssignmentId, 1, cfg.Until.UnixMilli(), cfg.Until, dir, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if string(parsed.Users[0].PolicyID[:]) != string(policyID) || string(parsed.EgressRef[:]) != string(egressID) {
		t.Fatalf("policy/egress IDs = %x/%x", parsed.Users[0].PolicyID, parsed.EgressRef)
	}
}

func TestQuotaFloorAndEgressBindAffectNewRuntime(t *testing.T) {
	dir := t.TempDir()
	cfg, fingerprint, _ := testConfig(t, dir, freePort(t), true)
	target := netipAddrPortFromPort(freePort(t))
	plan := buildPlanForTest(t, cfg, fingerprint)
	parsed, err := ParseConfig(plan, plan.Access.AssignmentId, 1, cfg.Until.UnixMilli(), cfg.Until, dir, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	grant := parsed.Users[0].Grant
	parsed.QuotaFloors = map[[16]byte]uint64{grant: 7}
	parsed.EgressBind = netip.MustParseAddr("127.0.0.2")
	withoutEgress := *parsed
	withoutEgress.EgressBind = netip.Addr{}
	if SpecHash(parsed, target) == SpecHash(&withoutEgress, target) {
		t.Fatal("egress bind did not change runtime spec")
	}
	runtime, err := New(parsed, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if remaining := runtime.QuotaRemaining()[grant]; remaining != 7 {
		t.Fatalf("runtime quota floor = %d", remaining)
	}
	if limit := runtime.tracker.limitFor(parsed.Users[0].Key); limit == nil || limit.Take(8) || limit.Remaining() != 7 {
		t.Fatal("runtime did not enforce persisted quota floor")
	}
}

func TestParseConfigRejectsMalformedCommercialReferences(t *testing.T) {
	dir := t.TempDir()
	cfg, fingerprint, _ := testConfig(t, dir, freePort(t), true)
	target := netipAddrPortFromPort(freePort(t))
	plan := buildPlanForTest(t, cfg, fingerprint)
	plan.EgressPolicyRef = []byte{1, 2, 3}
	if _, err := ParseConfig(plan, plan.Access.AssignmentId, 1, cfg.Until.UnixMilli(), cfg.Until, dir, target, time.Now()); err == nil {
		t.Fatal("accepted malformed egress reference")
	}
	plan.EgressPolicyRef = nil
	plan.Access.Upsert[0].AccessPolicyId = []byte{1}
	if _, err := ParseConfig(plan, plan.Access.AssignmentId, 1, cfg.Until.UnixMilli(), cfg.Until, dir, target, time.Now()); err == nil {
		t.Fatal("accepted malformed access policy reference")
	}
}

func TestPublicRuntimeBuildsDualStackDirectRoute(t *testing.T) {
	dir := t.TempDir()
	cfg, _, _ := testConfig(t, dir, freePort(t), true)
	cfg.PublicEgress = true
	cfg.EgressBind = netip.MustParseAddr("192.0.2.10")
	cfg.EgressBind6 = netip.MustParseAddr("2001:db8::10")
	runtime, err := New(cfg, netip.MustParseAddrPort("127.0.0.1:1"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	runtime.Close()
}

func TestFinalUsageSurvivesRuntimeExpiryAndRetry(t *testing.T) {
	tracker := NewTracker()
	user := User{Key: "example", Grant: [16]byte{1}, Principal: [16]byte{2}, Credential: [16]byte{3}, Generation: 4}
	now := time.Now()
	r := &Runtime{tracker: tracker, cfg: &Config{Until: now, Users: []User{user}}}
	tracker.RestoreUsage(user.Key, 30, 17)
	r.refreshLocked(now)
	if r.tracker != nil {
		t.Fatal("expired listener is still active")
	}
	batch := r.TakeUsage()
	if len(batch) != 1 || batch[0].Grant != user.Grant || batch[0].Upload != 30 || batch[0].Download != 17 {
		t.Fatalf("lost final bytes: %v", batch)
	}
	r.RestoreUsage(batch)
	retry := r.TakeUsage()
	if len(retry) != 1 || retry[0] != batch[0] || len(r.TakeUsage()) != 0 {
		t.Fatal("retry changed the grant or counted the same usage twice")
	}
}

type framedPacket struct{ N.PacketConn }

func (framedPacket) FrontHeadroom() int { return 44 }
func (framedPacket) RearHeadroom() int  { return 12 }

func TestTrackedPacketPreservesFramingSpace(t *testing.T) {
	packet := &trackedUDP{PacketConn: framedPacket{}}
	if N.CalculateFrontHeadroom(packet) != 44 || N.CalculateRearHeadroom(packet) != 12 {
		t.Fatal("UDP tracker hid the protocol framing size")
	}
}

type singleBytePacket struct{ N.PacketConn }

func (singleBytePacket) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, err := b.Write([]byte("a"))
	return M.Socksaddr{}, err
}
func (singleBytePacket) WritePacket(b *buf.Buffer, _ M.Socksaddr) error { b.Release(); return nil }

func TestSmallPacketsDebitOnlyMeteredBytes(t *testing.T) {
	tracker := NewTracker()
	q := limits.NewQuota(2)
	tracker.SetQuotaLimits(map[string]*limits.Quota{"u": q})
	pkt := &trackedUDP{PacketConn: singleBytePacket{}, tra: tracker, owner: "u", stats: tracker.user("u"), ctx: t.Context()}
	b := buf.NewPacket()
	if _, err := pkt.ReadPacket(b); err != nil {
		b.Release()
		t.Fatal(err)
	}
	if err := pkt.WritePacket(b, M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if usage := tracker.TakeUsage()["u"]; usage != [2]uint64{1, 1} || q.Remaining() != 0 {
		t.Fatalf("usage %v, remaining %d", usage, q.Remaining())
	}
}
