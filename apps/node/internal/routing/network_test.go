package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/protobuf/proto"
)

type hostKernelStub struct {
	fakeKernel
	addresses map[string]bool
	failed    string
}

func (k *hostKernelStub) EnsureAddress(a *artifact.HostAddress, owned bool) (bool, error) {
	if k.addresses[a.Address] {
		if !owned {
			return false, errors.New("conflict")
		}
		return false, nil
	}
	k.addresses[a.Address] = true
	return true, nil
}
func (k *hostKernelStub) ReleaseAddress(a *artifact.HostAddress) error {
	delete(k.addresses, a.Address)
	return nil
}
func (k *hostKernelStub) CheckAddress(_ context.Context, a *artifact.HostAddress) error {
	if !k.addresses[a.Address] || k.failed == a.Address {
		return errors.New("probe failed")
	}
	return nil
}
func (*hostKernelStub) CheckServiceTunnels([]*artifact.ServiceTunnel) error { return nil }

func executeNetwork(t *testing.T, w *Worker, p *artifact.RouterPlan, revision uint64) *control.Result {
	t.Helper()
	machine := []byte("0123456789abcdef")
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(encoded)
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: machine}, Revision: revision, ContentSha256: digest[:]}
	m := &artifact.Manifest{MachineId: machine, Desired: desired, SchemaVersion: 1, ExpiresAtMs: time.Now().Add(time.Minute).UnixMilli(), Payload: &artifact.Manifest_Routing{Routing: p}}
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if err = os.WriteFile(filepath.Join(w.dir, "artifacts", hex.EncodeToString(sum[:])), raw, 0600); err != nil {
		t.Fatal(err)
	}
	req := &local.ExecuteRequest{SchemaVersion: 1, SessionEpoch: 1, LocalHandle: sum[:], Instruction: &control.Instruction{
		Desired: desired, FullSnapshot: true, Routing: p.Intent, ArtifactSha256: sum[:], ExecuteBeforeUnix: m.ExpiresAtMs / 1000}}
	res, err := w.Execute(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func accessPlan() *artifact.RouterPlan {
	return &artifact.RouterPlan{Intent: &control.RoutingIntent{Engine: control.RoutingIntent_HOST_NETWORK_V1, Enabled: true}, LocalAsn: 64512, RouterIdV4: []byte{192, 0, 2, 1}, FibMode: "none",
		HostAddresses: []*artifact.HostAddress{{Address: "12.34.56.10", Prefix: "12.34.56.0/24", Mode: "dummy", ProbePort: 443, ExpiresUnix: time.Now().Unix() + 3600, AuthorizationId: randomBytes(16)}}}
}

func TestServiceWorkerNoBIRDAndAddressRollback(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	speaker := mockSpeaker(dir)
	speaker.HostOnly = true
	speaker.Run = func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("BIRD executed on leaf")
		return nil, nil
	}
	k := &hostKernelStub{addresses: map[string]bool{}}
	w, err := Open(dir, speaker, k)
	if err != nil {
		t.Fatal(err)
	}
	for _, engine := range []control.RoutingIntent_Engine{control.RoutingIntent_BIRD, control.RoutingIntent_HOST_NETWORK_V1} {
		unauthorized := accessPlan()
		unauthorized.Intent.Engine = engine
		unauthorized.Intent.BgpEnabled = true
		if result := executeNetwork(t, w, unauthorized, 1); result.ErrorCode != "invalid_plan" {
			t.Fatal("host-only worker allowed BGP")
		}
	}
	key := w.accessKey.PublicKey()
	remote, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := remote.PublicKey()
	plan := accessPlan()
	plan.ServiceTunnels = []*artifact.ServiceTunnel{{PeerMachineId: randomBytes(16), LinkId: randomBytes(16), LocalPublicKey: key[:], PeerPublicKey: peer[:], LocalIp: "10.1.1.1", PeerIp: "10.1.1.2",
		Endpoint: "10.2.1.2:51820", ListenPort: 51821, Mtu: 1400, ServiceIps: []string{"10.1.1.2"}}}
	if result := executeNetwork(t, w, plan, 1); result.State != control.ResultState_VERIFIED {
		t.Fatal(result)
	}
	if !w.Status(t.Context()).Ready || len(k.links) != 1 || !k.addresses["12.34.56.10"] {
		t.Fatal("host not ready")
	}
	// Simulate an OS reboot while the committed manifest and key survive.
	k.addresses = map[string]bool{}
	w, err = Open(dir, speaker, k)
	if err != nil || w.accessKey.PublicKey() != key {
		t.Fatal(err)
	}
	if err = w.RestoreLinks(); err != nil || !w.Status(t.Context()).Ready {
		t.Fatal(err)
	}
	added := proto.Clone(plan.HostAddresses[0]).(*artifact.HostAddress)
	added.Address = "12.34.56.11"
	k.failed = added.Address
	plan.HostAddresses = append(plan.HostAddresses, added)
	if result := executeNetwork(t, w, plan, 2); result.ErrorCode != "host_preflight_failed" || result.Active.Revision != 1 {
		t.Fatal(result)
	}
	if k.addresses[added.Address] || !k.addresses["12.34.56.10"] {
		t.Fatal("incorrect rollback")
	}
	k.addresses[added.Address] = true
	k.failed = ""
	if result := executeNetwork(t, w, plan, 3); result.ErrorCode != "host_preflight_failed" || !k.addresses[added.Address] {
		t.Fatal("removed unmanaged address")
	}
	plan.HostAddresses = nil
	plan.ServiceTunnels = nil
	if result := executeNetwork(t, w, plan, 4); result.State != control.ResultState_VERIFIED || k.addresses["12.34.56.10"] || !k.addresses[added.Address] {
		t.Fatal(result)
	}
}

func TestHostExportsRequirePrefixAndSession(t *testing.T) {
	p := accessPlan()
	p.Intent.BgpEnabled = true
	p.OriginPrefixes = []string{p.HostAddresses[0].Prefix}
	p.Peers = []*artifact.Peer{{Id: randomBytes(16), RemoteIp: []byte{192, 0, 2, 5}, LocalIp: []byte{192, 0, 2, 6}, PeerAsn: 64513, Multihop: 1, MaxPrefixes: 10, ExportPrefixes: p.OriginPrefixes}}
	speaker := mockSpeaker(t.TempDir())
	reply := "12.34.57.0/24 unreachable"
	speaker.Run = func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
		if !strings.Contains(args[len(args)-1], "show route 12.34.56.0/24 export edge_peer_c0000205") {
			t.Fatal(args)
		}
		return []byte(reply), nil
	}
	samples := []*control.RoutingPeerSample{{PeerId: p.Peers[0].Id, State: "established", ExportedCount: 1}}
	if speaker.checkExports(t.Context(), p, samples) == nil {
		t.Fatal("accepted different prefix")
	}
	reply = "12.34.56.0/24 unreachable"
	if speaker.checkExports(t.Context(), p, samples) != nil {
		t.Fatal("denied exact prefix")
	}
	samples[0].State = "idle"
	if speaker.checkExports(t.Context(), p, samples) == nil {
		t.Fatal("accepted idle peer")
	}
	cfg, _, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	additional := netip.MustParsePrefix("12.34.57.0/24")
	cfg.Peers[0].Export = append(cfg.Peers[0].Export, additional)
	p.HostAddresses[0].ExpiresUnix = 1
	if got := restrictExpired(cfg, p); len(got.Peers[0].Export) != 1 || got.Peers[0].Export[0] != additional {
		t.Fatal("withdrawn unrelated prefix")
	}
}

func TestUnsupportedHostConfigurations(t *testing.T) {
	for _, mutate := range []func(*artifact.RouterPlan){
		func(p *artifact.RouterPlan) { p.Intent.Engine = control.RoutingIntent_BIRD },
		func(p *artifact.RouterPlan) { p.HostAddresses[0].Mode = "shell" },
		func(p *artifact.RouterPlan) { p.HostAddresses[0].Address = "169.254.169.254" },
		func(p *artifact.RouterPlan) { p.HostAddresses[0].Address = "1.2.3.4" },
		func(p *artifact.RouterPlan) {
			p.HostAddresses[0].Mode = "interface"
			p.HostAddresses[0].Device = "eth0"
			p.HostAddresses[0].MaskBits = 1
		},
		func(p *artifact.RouterPlan) { p.HostAddresses[0].AnycastGroup = "../invalid" },
		func(p *artifact.RouterPlan) { p.HostAddresses = append(p.HostAddresses, p.HostAddresses[0]) },
		func(p *artifact.RouterPlan) {
			p.HostAddresses[0].ProbePort = 0
			p.OriginPrefixes = []string{p.HostAddresses[0].Prefix}
			p.Intent.BgpEnabled = true
		},
	} {
		p := accessPlan()
		mutate(p)
		if _, _, err := Compile(p); err == nil {
			t.Fatal("invalid host plan admitted")
		}
	}
}

func TestHostRecoveryHoldsExportsUntilListenerReady(t *testing.T) {
	dir := t.TempDir()
	speaker := mockSpeaker(dir)
	p := accessPlan()
	p.Intent.BgpEnabled = true
	a := p.HostAddresses[0]
	p.OriginPrefixes = []string{a.Prefix}
	p.Peers = []*artifact.Peer{{Id: randomBytes(16), RemoteIp: []byte{192, 0, 2, 5}, LocalIp: []byte{192, 0, 2, 6}, PeerAsn: 64513, Multihop: 1, MaxPrefixes: 10, ExportPrefixes: p.OriginPrefixes}}
	k := &hostKernelStub{addresses: map[string]bool{}, failed: a.Address}
	hosts := transition(k, nil, p)
	if err := hosts.stage(t.Context(), true); err != nil || !hosts.unavailable[a.Prefix] {
		t.Fatal("reboot failed to withhold the affected prefix", err)
	}
	w := &Worker{kernel: k, speaker: speaker, plan: p, unavailable: hosts.unavailable}
	if err := w.revokeExpired(t.Context()); err != nil || len(w.unavailable) != 1 {
		t.Fatal("unhealthy export resumed", err)
	}
	cfg, _, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	healthy, err := speaker.render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if matchesConfiguration(speaker.ConfigPath, sha256.Sum256(healthy)) {
		t.Fatal("unstaged listener advertised")
	}
	k.failed = ""
	if err = w.revokeExpired(t.Context()); err != nil || len(w.unavailable) != 0 || !matchesConfiguration(speaker.ConfigPath, sha256.Sum256(healthy)) {
		t.Fatal("healthy export did not resume", err)
	}
}

func TestAccessOnlyDeniesPendingRouterJournal(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	speaker := mockSpeaker(dir)
	speaker.HostOnly = true
	pending, _ := routerCheckpoint(t, speaker, 1)
	if err := writePrivate(filepath.Join(dir, "pending.bin"), pending); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, speaker, &fakeKernel{}); err == nil || !strings.Contains(err.Error(), "host-only") {
		t.Fatal("accepted BIRD journal on an access-only worker", err)
	}
}
