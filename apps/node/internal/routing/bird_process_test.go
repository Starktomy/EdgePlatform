package routing

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBIRDSpeakerValidatesActivatesAndRestores(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bird.conf")
	if err := os.WriteFile(path, []byte("previous\n"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	failReload := true
	speaker := BIRDSpeaker{
		Binary: "bird", Client: "birdc", ConfigPath: path, Socket: dir + "/bird.sock",
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls++
			if name == "birdc" && args[2] != "show status" && args[2] != `configure "`+path+`"` {
				t.Fatalf("unexpected control command: %q", args)
			}
			if name == "birdc" && failReload {
				return nil, os.ErrInvalid
			}
			return []byte("Daemon is up and running\nReconfigured"), nil
		},
	}
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "none"}
	candidate, err := speaker.Prepare(context.Background(), cfg)
	if err != nil || !bytes.Contains(candidate, []byte("router id 192.0.2.1")) {
		t.Fatalf("prepare = %v, %q", err, candidate)
	}
	if _, err := os.Stat(path + ".candidate"); !os.IsNotExist(err) {
		t.Fatal("validation left a private candidate behind")
	}
	if err = speaker.Activate(context.Background(), candidate); err == nil {
		t.Fatal("failed reload was reported as successful")
	}
	previous, err := os.ReadFile(path)
	if err != nil || string(previous) != "previous\n" {
		t.Fatalf("rollback content = %q, %v", previous, err)
	}
	failReload = false
	if err = speaker.Activate(context.Background(), candidate); err != nil {
		t.Fatal(err)
	}
	installed, _ := os.ReadFile(path)
	if !bytes.Equal(installed, candidate) {
		t.Fatal("candidate was not installed")
	}
	if err = speaker.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 4 {
		t.Fatalf("runner calls = %d", calls)
	}
}

func TestNativeSitePolicyIsValidatedWithCandidate(t *testing.T) {
	bin, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("BIRD 2 missing")
	}
	root := t.TempDir()
	s := BIRDSpeaker{Binary: bin, SitePath: filepath.Join(root, "site.conf"), ConfigPath: filepath.Join(root, "bird.conf")}
	site := []byte(`function edge_site_export6() { return true; }
function edge_site_import6() { return net ~ [2000::/3{3,48}]; }
function edge_site_kernel6(bool full) { return full && source = RTS_BGP; }
protocol bfd site_bfd { interface "*" {}; }
`)
	if err = os.WriteFile(s.SitePath, site, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), BGPEnabled: true, LocalASN: 64512, FibMode: "filtered",
		Origin: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
		Peers: []Peer{{LocalIP: netip.MustParseAddr("2001:db8::1"), RemoteIP: netip.MustParseAddr("2001:db8::2"),
			RemoteASN: 64513, Multihop: 2, MaxPrefixes: 10000, ImportFullTable: true, BFD: true, Export: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")}}}}
	data, err := s.Prepare(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{string(site), "if !edge_site_import6() then reject;", "edge_site_kernel6(false)", `proto = "edge_origin6" && edge_site_export6() && net ~`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Fatalf("missing %s", want)
		}
	}
	if err = os.Chmod(s.SitePath, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Prepare(t.Context(), cfg); err == nil {
		t.Fatal("accepted writable policy")
	}
	cfg.BGPEnabled = false
	cfg.Peers = nil
	if data, err = s.Prepare(t.Context(), cfg); err != nil || bytes.Contains(data, site) {
		t.Fatal("disabled BGP loaded native protocols")
	}
}

func TestRestoreCommittedLinks(t *testing.T) {
	kernel := new(fakeKernel)
	w := Worker{kernel: kernel, active: []*WireGuardLink{{Name: "edgewg1"}, {Name: "edgewg2"}}}
	if err := w.RestoreLinks(); err != nil || len(kernel.links) != 2 {
		t.Fatal(err, kernel.links)
	}
}

func TestBIRDWaitsForCompletedProtocolRestart(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	s := BIRDSpeaker{ConfigPath: filepath.Join(dir, "bird.conf"), Socket: filepath.Join(dir, "bird.ctl"), Client: "birdc"}
	s.Run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[2] == "show status" {
			return []byte("Daemon is up and running"), nil
		}
		if args[2] != `configure "`+s.ConfigPath+`"` {
			t.Fatal("unexpected command")
		}
		calls++
		if calls == 1 {
			return []byte("BIRD 2.18 ready.\nReconfiguration in progress\n"), nil
		}
		return []byte("Reconfigured\n"), nil
	}
	if err := s.Activate(t.Context(), []byte("protocol device {}")); err != nil || calls != 2 {
		t.Fatalf("reload: %v, %d calls", err, calls)
	}
	s.Run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		return []byte("Not Reconfigured"), nil
	}
	if err := s.Activate(t.Context(), []byte("other")); err == nil {
		t.Fatal("accepted negative completion")
	}
	stored, err := os.ReadFile(s.ConfigPath)
	if err != nil || string(stored) != "protocol device {}" {
		t.Fatal("previous file lost")
	}
}
