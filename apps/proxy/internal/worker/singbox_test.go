package worker

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/singbox"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	dnslocal "github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	singjson "github.com/sagernet/sing/common/json"
)

func sbFreePort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	return port
}

func sbEcho(t *testing.T) (string, func()) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String(), func() { _ = l.Close() }
}

func sbPlan(f *fixture, revision, generation uint64, port uint16, uuid string) *artifact.ProxyPlan {
	now := time.Now()
	in := &artifact.Inbound{
		EndpointId: f.ep1, RealmId: f.machine, Protocol: "vless", LinkTransport: "tcp",
		SecurityMode: "none", RequireDisconnect: true, RequireAccounting: true,
		Listener: &artifact.Listener{Address: loopback.AsSlice(), Port: uint32(port), Transport: artifact.Listener_TCP},
	}
	binding := &access.Binding{
		PrincipalId: f.principal, CredentialId: f.principal, Generation: generation, EntitlementId: f.entitlement,
		RealmId: f.machine, EndpointIds: [][]byte{f.ep1}, ValidFromMs: now.Add(-time.Minute).UnixMilli(),
		ValidUntilMs: now.Add(time.Hour).UnixMilli(),
		Identity:     &access.Binding_Protocol{Protocol: &access.ProtocolIdentity{Protocol: "vless", SealedMaterial: []byte(uuid)}},
	}
	return &artifact.ProxyPlan{
		Inbounds: []*artifact.Inbound{in},
		Access: &access.AccessBundle{AssignmentId: f.machine, Revision: revision, FullSnapshot: true,
			ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Grants: []*access.Grant{testQuotaGrant(f.entitlement)},
			Upsert: []*access.Binding{binding}},
	}
}

func testBoxContext(ctx context.Context, in *inbound.Registry, out *outbound.Registry) context.Context {
	dnsRegistry := dns.NewTransportRegistry()
	dnslocal.RegisterTransport(dnsRegistry)
	return box.Context(ctx, in, out, endpoint.NewRegistry(), dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
}

func sbClient(t *testing.T, socksPort, serverPort uint16, uuid string) (*box.Box, func()) {
	t.Helper()
	return sbProtocolClient(t, socksPort, serverPort, "vless", uuid)
}

func sbProtocolClient(t *testing.T, socksPort, serverPort uint16, protocol, uuid string) (*box.Box, func()) {
	t.Helper()
	raw := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":%q,"tag":"proxy-out","server":"127.0.0.1","server_port":%d,"uuid":%q}],"route":{"final":"proxy-out"}}`, socksPort, protocol, serverPort, uuid)
	ctx, cancel := context.WithCancel(context.Background())
	in := inbound.NewRegistry()
	socks.RegisterInbound(in)
	out := outbound.NewRegistry()
	vless.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	direct.RegisterOutbound(out)
	ctx = testBoxContext(ctx, in, out)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(raw))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		t.Fatal(err)
	}
	return instance, func() { _ = instance.Close(); cancel() }
}

func sbSocksDial(proxyPort, targetPort uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		_ = c.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks greeting: %v (%v)", reply, err)
	}
	if _, err := c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(targetPort >> 8), byte(targetPort)}); err != nil {
		_ = c.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil || head[1] != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("socks connect: %v (%v)", head, err)
	}
	_, _ = io.CopyN(io.Discard, c, 6)
	return c, nil
}

func sbEchoRoundTrip(conn net.Conn, value string) error {
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(value)); err != nil {
		return err
	}
	buf := make([]byte, len(value))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != value {
		return fmt.Errorf("echo = %q", buf)
	}
	return nil
}

func TestVMessTunnelSurvivesControlSessionReplay(t *testing.T) {
	target, stopEcho := sbEcho(t)
	defer stopEcho()
	f := newFixture(t, target)
	w := f.open()
	serverPort, socksPort := sbFreePort(t), sbFreePort(t)
	const uuid = "11111111-1111-4111-8111-111111111111"
	plan := sbPlan(f, 1, 1, serverPort, uuid)
	plan.Inbounds[0].Protocol = "vmess"
	plan.Access.Upsert[0].GetProtocol().Protocol = "vmess"
	command := f.request(plan)
	applySnapshot(t, w, command, control.ResultState_VERIFIED)
	_, stop := sbProtocolClient(t, socksPort, serverPort, "vmess", uuid)
	defer stop()
	tunnel, err := sbSocksDial(socksPort, mustPort(t, target))
	must(t, err)
	defer tunnel.Close()
	must(t, sbEchoRoundTrip(tunnel, "before"))
	command.SessionEpoch++
	result := applySnapshot(t, w, command, control.ResultState_VERIFIED)
	if result.ExecutedUnderEpoch != command.SessionEpoch || len(result.Access.Changed) != 0 {
		t.Fatal("unexpected subscription changes during control reconnect")
	}
	must(t, sbEchoRoundTrip(tunnel, "after"))
}

func TestWorkerSingboxVLESSLifecycle(t *testing.T) {
	target, stopEcho := sbEcho(t)
	defer stopEcho()
	f := newFixture(t, target)
	serverPort := sbFreePort(t)
	socksPort := sbFreePort(t)
	uuid1 := "11111111-1111-4111-8111-111111111111"
	uuid2 := "22222222-2222-4222-8222-222222222222"
	w := f.open()
	firstPlan := sbPlan(f, 1, 1, serverPort, uuid1)
	grantID := [16]byte(firstPlan.Access.Grants[0].Id)
	cmd := f.request(firstPlan)
	result, err := w.Execute(context.Background(), cmd)
	must(t, err)
	if result.State != control.ResultState_VERIFIED || result.Active.GetTarget().GetModule() != control.Module_PROXY {
		t.Fatalf("result = %v", result)
	}
	status, err := w.Status(context.Background(), &local.StatusRequest{})
	must(t, err)
	if !status.Health.Ready {
		t.Fatalf("sing-box worker not ready: %v", status)
	}
	_, stopClient := sbClient(t, socksPort, serverPort, uuid1)
	defer stopClient()
	conn, err := sbSocksDial(socksPort, mustPort(t, target))
	must(t, err)
	must(t, sbEchoRoundTrip(conn, "vless-one"))
	_ = conn.Close()
	consumed := w.singbox.QuotaRemaining()[grantID]
	if consumed >= firstPlan.Access.Grants[0].ReservedUnits {
		t.Fatalf("sing-box traffic did not consume quota: %d", consumed)
	}
	// Rotate the identity (generation must advance), verify evidence and hot
	// update, then restart from the durable checkpoint.
	second := f.request(sbPlan(f, 2, 2, serverPort, uuid2))
	result, err = w.Execute(context.Background(), second)
	must(t, err)
	if result.State != control.ResultState_VERIFIED || result.Access == nil ||
		result.Access.AccessRevision != second.Instruction.Desired.Revision {
		t.Fatalf("rotation result = %v", result)
	}
	w.Close()
	restored, err := Open(f.dir, f.target)
	must(t, err)
	defer restored.Close()
	status, err = restored.Status(context.Background(), &local.StatusRequest{})
	must(t, err)
	if !status.Health.Ready {
		t.Fatalf("restored worker not ready: %v", status)
	}
	if remaining := restored.singbox.QuotaRemaining()[grantID]; remaining != consumed {
		t.Fatalf("restored sing-box quota = %d, want %d", remaining, consumed)
	}
	secondPort := sbFreePort(t)
	_, stopClient2 := sbClient(t, secondPort, serverPort, uuid2)
	defer stopClient2()
	conn2, err := sbSocksDial(secondPort, mustPort(t, target))
	must(t, err)
	must(t, sbEchoRoundTrip(conn2, "vless-two"))
	_ = conn2.Close()

	removedPlan := sbPlan(f, 3, 2, serverPort, uuid2)
	removedPlan.Access.Upsert = nil
	removedPlan.Access.Revoke = []*access.Revocation{{CredentialId: f.principal, DenyThroughGeneration: 2, CloseExisting: true}}
	removed := f.request(removedPlan)
	result, err = restored.Execute(context.Background(), removed)
	must(t, err)
	if result.State != control.ResultState_VERIFIED || result.Access == nil || len(result.Access.Changed) != 1 {
		t.Fatalf("revocation result = %v", result)
	}
	// A removed identity cannot create a new authenticated stream after the
	// worker has applied its revocation high-water mark.
	if conn, dialErr := sbSocksDial(secondPort, mustPort(t, target)); dialErr == nil {
		if echoErr := sbEchoRoundTrip(conn, "removed"); echoErr == nil {
			_ = conn.Close()
			t.Fatal("revoked VLESS user was accepted")
		}
		_ = conn.Close()
	}
}

func TestWorkerSingboxUsesConfiguredEgressSource(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer listener.Close()
	remote := make(chan string, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			select {
			case remote <- host:
			default:
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	f := newFixture(t, listener.Addr().String())
	egressID := id()
	writeWorkerSettings(t, f.dir, settingsDocument{
		Version: settingsVersion,
		Egress:  map[string]egressRecord{hex.EncodeToString(egressID): {IPv4: "127.0.0.2"}},
	})
	serverPort := sbFreePort(t)
	plan := sbPlan(f, 1, 1, serverPort, "11111111-1111-4111-8111-111111111111")
	plan.EgressPolicyRef = egressID
	w := f.open()
	result, err := w.Execute(context.Background(), f.request(plan))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("result = %v", result)
	}
	socksPort := sbFreePort(t)
	_, stopClient := sbClient(t, socksPort, serverPort, "11111111-1111-4111-8111-111111111111")
	defer stopClient()
	conn, err := sbSocksDial(socksPort, mustPort(t, listener.Addr().String()))
	must(t, err)
	must(t, sbEchoRoundTrip(conn, "egress-source"))
	_ = conn.Close()
	select {
	case source := <-remote:
		if source != "127.0.0.2" {
			t.Fatalf("sing-box egress source = %s", source)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("origin did not observe an egress connection")
	}
}

func mustPort(t *testing.T, address string) uint16 {
	t.Helper()
	_, raw, err := net.SplitHostPort(address)
	must(t, err)
	var port uint16
	if _, err := fmt.Sscanf(raw, "%d", &port); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestSubscriptionScopeRestoresRightsWithoutRevivingCredentials(t *testing.T) {
	target, stopEcho := sbEcho(t)
	defer stopEcho()
	f := newFixture(t, target)
	port := sbFreePort(t)
	const first = "11111111-1111-4111-8111-111111111111"
	const changed = "22222222-2222-4222-8222-222222222222"
	w := f.open()
	apply := func(version, revision uint64, uuid string, revoke bool, want control.ResultState) {
		t.Helper()
		plan := sbPlan(f, version, 1, port, uuid)
		plan.Access.Upsert[0].EntitlementRevision = revision
		if uuid == "" {
			plan.Access.Upsert = nil
			plan.Access.Grants = nil
		}
		if revoke {
			plan.Access.Revoke = []*access.Revocation{{CredentialId: f.principal, DenyThroughGeneration: 1, CloseExisting: true}}
		}
		r := applySnapshot(t, w, f.request(plan), want)
		if want == control.ResultState_FAILED && r.ErrorCode != "stale_revision" {
			t.Fatalf("unexpected failure %q", r.ErrorCode)
		}
	}
	const ok, denied = control.ResultState_VERIFIED, control.ResultState_FAILED
	apply(1, 0, "", false, ok)
	w.Close()
	w = f.open()
	apply(2, 2, first, false, ok)
	apply(3, 0, "", false, ok)
	w.Close()
	w = f.open()
	apply(4, 2, first, false, denied)
	apply(5, 3, changed, false, denied)
	apply(6, 4, first, false, ok)
	apply(7, 3, first, false, denied)
	apply(8, 0, "", true, ok)
	w.Close()
	w = f.open()
	apply(9, 6, first, false, denied)
}

func TestSingboxPolicyRevisionClosesExistingConnection(t *testing.T) {
	target, stopEcho := sbEcho(t)
	defer stopEcho()
	f := newFixture(t, target)
	serverPort, socksPort := sbFreePort(t), sbFreePort(t)
	const user = "11111111-1111-4111-8111-111111111111"
	w := f.open()
	first := sbPlan(f, 1, 1, serverPort, user)
	result, err := w.Execute(t.Context(), f.request(first))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("initial result = %v", result)
	}
	_, stopClient := sbClient(t, socksPort, serverPort, user)
	defer stopClient()
	conn, err := sbSocksDial(socksPort, mustPort(t, target))
	must(t, err)
	defer conn.Close()
	must(t, sbEchoRoundTrip(conn, "before-policy-change"))

	updated := sbPlan(f, 2, 1, serverPort, user)
	updated.Access.Upsert[0].AccessPolicyId = []byte("0123456789abcdef")
	updated.Access.Upsert[0].AccessPolicy = &access.AccessPolicy{MaxConnections: 1, MaxDevices: 1}
	result, err = w.Execute(t.Context(), f.request(updated))
	must(t, err)
	if result.State != control.ResultState_VERIFIED || result.Access == nil || len(result.Access.Changed) != 1 ||
		result.Access.Changed[0].ClosedConnections != 1 {
		t.Fatalf("policy update result = %v", result)
	}
}

func TestWorkerSingboxExtendedManifest(t *testing.T) {
	target, stop := sbEcho(t)
	defer stop()
	f := newFixture(t, target)
	w := f.open()
	capabilities, err := w.Describe(t.Context(), &local.DescribeRequest{})
	must(t, err)
	if slices.Contains(capabilities.Features, policy.SingBox114Capability) != singbox.ExtendedBuild ||
		slices.Contains(capabilities.SchemaVersions, policy.SingBox114Schema) != singbox.ExtendedBuild {
		t.Fatal("advertised capabilities do not match this build")
	}
	plan := sbPlan(f, 1, 1, sbFreePort(t), "11111111-1111-4111-8111-111111111111")
	plan.Inbounds[0].Singbox = &artifact.SingBoxOptions{MultiplexEnabled: true, MultiplexPadding: true}
	req := f.requestSchema(plan, policy.SingBox114Schema)
	result, err := w.Execute(t.Context(), req)
	must(t, err)
	if (result.State == control.ResultState_VERIFIED) != singbox.ExtendedBuild {
		t.Fatalf("unexpected schema 2 execution state %v", result.State)
	}
}
