package routing

import (
	"bytes"
	"context"
	"net/netip"
	"os"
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
