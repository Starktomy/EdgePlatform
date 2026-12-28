package worker

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/protobuf/proto"
)

func applySnapshot(t *testing.T, w *Worker, req *local.ExecuteRequest, state control.ResultState) *control.Result {
	t.Helper()
	result, err := w.Execute(t.Context(), req)
	must(t, err)
	if result.State != state {
		t.Fatalf("state %v want %v, code %q", result.State, state, result.ErrorCode)
	}
	return result
}

func TestArtifactLifetime(t *testing.T) {
	f := newFixture(t, "127.0.0.1:1")
	w := f.open()
	root := filepath.Join(f.dir, "artifacts")
	path := func(r *local.ExecuteRequest) string { return filepath.Join(root, hex.EncodeToString(r.LocalHandle)) }
	cutoff := time.Now().Add(2 * time.Hour)
	a := f.request(f.plan(1, 0, nil))
	b := f.request(f.plan(2, 0, nil))
	applySnapshot(t, w, a, control.ResultState_VERIFIED)
	checkpoint := applySnapshot(t, w, b, control.ResultState_VERIFIED)
	staged := f.plan(3, 0, nil)
	staged.Access.ExpiresAtMs = cutoff.Add(time.Hour).UnixMilli()
	pending := f.request(staged)
	other := *f
	other.machine = id()
	foreign := other.request(other.plan(2, 0, nil))
	keep := []string{path(b), path(pending), path(foreign)}
	raw, err := os.ReadFile(path(a))
	must(t, err)
	for _, name := range []string{".pending-stage", "notes", strings.ToUpper(hex.EncodeToString(a.LocalHandle)), strings.Repeat("a", 64)} {
		file := filepath.Join(root, name)
		must(t, os.WriteFile(file, raw, 0600))
		keep = append(keep, file)
	}
	symlink := filepath.Join(root, strings.Repeat("b", 64))
	must(t, os.Symlink(path(a), symlink))
	keep = append(keep, symlink)
	linked := f.request(f.plan(4, 0, nil))
	must(t, os.Link(path(linked), filepath.Join(f.dir, "other-link")))
	keep = append(keep, path(linked))
	insecure := f.request(f.plan(5, 0, nil))
	must(t, os.Chmod(path(insecure), 0644))
	keep = append(keep, path(insecure))
	must(t, w.collectArtifacts(t.Context(), time.Now()))
	_, err = os.Stat(path(a))
	must(t, err)
	must(t, w.collectArtifacts(t.Context(), cutoff))
	if _, err := os.Stat(path(a)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired, superseded artifact survived")
	}
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("unexpected removal %s: %v", p, err)
		}
	}

	// A scan can see a stale checkpoint while Execute commits the next
	// revision. It must compare the current handle again at unlink time.
	oldInfo, err := os.Stat(path(pending))
	must(t, err)
	w.Close()
	w = f.open()
	if retry := applySnapshot(t, w, b, control.ResultState_VERIFIED); !proto.Equal(retry, checkpoint) {
		t.Fatal("lost durable receipt")
	}
	applySnapshot(t, w, pending, control.ResultState_VERIFIED)
	dir, err := os.OpenRoot(root)
	must(t, err)
	defer dir.Close()
	must(t, w.removeExpired(dir, filepath.Base(path(pending)), oldInfo, pending.LocalHandle))
	_, err = os.Stat(path(pending))
	must(t, err)
	must(t, w.collectArtifacts(t.Context(), cutoff.Add(time.Hour)))
	if _, err := os.Stat(path(b)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("previous checkpoint was not collected")
	}
	w.Close()
	w = f.open()
	applySnapshot(t, w, pending, control.ResultState_VERIFIED)
}

func TestCollectionRejectsUnsafeDirectories(t *testing.T) {
	f := newFixture(t, "127.0.0.1:1")
	w := f.open()
	r := f.request(f.plan(1, 0, nil))
	applySnapshot(t, w, r, control.ResultState_VERIFIED)
	root := filepath.Join(f.dir, "artifacts")
	old := f.request(f.plan(2, 0, nil))
	cutoff := time.Now().Add(time.Hour * 2)
	must(t, os.Chmod(root, 0755))
	if !errors.Is(w.collectArtifacts(t.Context(), cutoff), errInvalid) {
		t.Fatal("insecure artifact directory accepted")
	}
	must(t, os.Chmod(root, 0700))
	must(t, os.Rename(root, root+".old"))
	must(t, os.Symlink(root+".old", root))
	if !errors.Is(w.collectArtifacts(t.Context(), cutoff), errInvalid) {
		t.Fatal("redirected artifact directory accepted")
	}
	_, err := os.Stat(filepath.Join(root, hex.EncodeToString(old.LocalHandle)))
	must(t, err)
	must(t, os.Remove(root))
	must(t, os.Rename(root+".old", root))
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(w.collectArtifacts(cancelled, cutoff), context.Canceled) {
		t.Fatal("collector ignored cancellation")
	}
}

func TestRevokedGenerationAfterRestart(t *testing.T) {
	f := newFixture(t, "127.0.0.1:1")
	w := f.open()
	password := hash(t, "test")
	old := f.request(f.plan(1, 1, password))
	applySnapshot(t, w, old, control.ResultState_VERIFIED)
	applySnapshot(t, w, f.request(f.plan(2, 0, nil)), control.ResultState_VERIFIED)
	w.Close()
	w = f.open()
	for _, req := range []*local.ExecuteRequest{old, f.request(f.plan(3, 1, password))} {
		r := applySnapshot(t, w, req, control.ResultState_FAILED)
		if r.ErrorCode != "stale_revision" {
			t.Fatal(r.ErrorCode)
		}
	}
	applySnapshot(t, w, f.request(f.plan(3, 2, password)), control.ResultState_VERIFIED)
}
