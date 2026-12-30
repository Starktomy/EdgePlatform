package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	sec "edge.local/platform/contracts/security"
)

// Run only under a reaping init in a disposable Alpine guest with loopback.
// The fixture implements enrollment and mTLS heartbeats, including a lost
// enrollment response. No API installation or external credentials are needed.
func TestAlpineOpenRC(t *testing.T) {
	if os.Getenv("EDGE_OPENRC_SMOKE") != "1" {
		t.Skip("requires an offline Alpine test guest")
	}
	interfaces, err := net.Interfaces()
	check(t, err)
	if os.Getppid() != 1 || os.Geteuid() != 0 || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("expected a disposable guest with only loopback")
	}
	a := newTestAPI(t)
	var epoch, heartbeats atomic.Uint64
	a.stream = func(stream pb.MachineControl_ConnectServer) error {
		frame, err := stream.Recv()
		if err != nil {
			return err
		}
		for _, capability := range []string{proxyCapability, policy.CDNCapability, "routing_bird_v1"} {
			if !slices.Contains(frame.GetHello().GetCapabilities(), capability) {
				return errors.New("missing worker capability")
			}
		}
		w := welcome(epoch.Add(1))
		if err := stream.Send(w); err != nil {
			return err
		}
		for {
			frame, err = stream.Recv()
			if err != nil {
				return err
			}
			if !sameSession(frame.Session, w.Session) || frame.GetHeartbeat().GetNonce() == 0 {
				return errors.New("invalid heartbeat")
			}
			if err = stream.Send(&pb.ControlFrame{Session: w.Session, Body: &pb.ControlFrame_LeaseRenewed{LeaseRenewed: frame.GetHeartbeat()}}); err != nil {
				return err
			}
			heartbeats.Store(w.Session.Epoch)
		}
	}
	key := ed25519.NewKeyFromSeed(random(32))
	pub := key.Public().(ed25519.PublicKey)
	machine := hex.EncodeToString(a.id)
	var confirmed atomic.Bool
	a.security = func(ctx context.Context, in *pb.SecurityReport) (*pb.SecuritySnapshot, error) {
		cert := clientCert(ctx)
		now := time.Now()
		var r sec.Report
		if cert == nil || cert.Subject.CommonName != machine || sec.Decode(in.ReportJson, &r) != nil || !r.Valid(now) {
			return nil, errors.New("invalid security report")
		}
		if r.Revision == 2 && r.Firewall == "ready" && r.XDP == "ready" && r.Journal == "ready" {
			for _, ev := range r.Events {
				if ev.Kind == "ssh_failure" && ev.Action == "limit" && ev.Source == "192.0.2.6" {
					confirmed.Store(true)
				}
			}
		}
		plan := sec.Plan{Version: 1, Machine: machine, Revision: 2, Issued: now.Unix(), Rules: []sec.Rule{
			{ID: machine, Source: "192.0.2.5/32", Action: "deny", Services: []string{"cdn"}, Expires: now.Unix() + 300},
		}}
		raw, err := json.Marshal(plan)
		if err != nil {
			return nil, err
		}
		return &pb.SecuritySnapshot{PlanJson: raw, Signature: ed25519.Sign(key, raw), PublicKey: pub}, nil
	}
	cmd := exec.CommandContext(t.Context(), "python3", "-u", "/root/openrc_smoke.py", a.addr, a.caPath, a.tokenPath, machine, hex.EncodeToString(pub))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	check(t, cmd.Run())
	if !confirmed.Load() {
		t.Fatal("missing authenticated host protection receipt and SSH event")
	}
	if epoch.Load() < 5 || heartbeats.Load() != epoch.Load() {
		t.Fatalf("expected a fresh authenticated session after rollback, got epoch %d and heartbeat %d", epoch.Load(), heartbeats.Load())
	}
}
