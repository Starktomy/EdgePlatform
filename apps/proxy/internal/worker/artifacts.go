package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"syscall"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

// Collection is independent of the gRPC request deadline. Only the final
// checkpoint comparison and unlink serialize with Execute.
func (w *Worker) collectLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if err := w.collectArtifacts(ctx, time.Now()); err != nil && ctx.Err() == nil {
			log.Print("proxy artifact cleanup incomplete")
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-w.changed:
		}
	}
}

func (w *Worker) collectArtifacts(ctx context.Context, now time.Time) error {
	w.mu.Lock()
	machine := bytes.Clone(w.request.GetInstruction().GetDesired().GetTarget().GetAssignmentId())
	active := hex.EncodeToString(w.request.GetLocalHandle())
	w.mu.Unlock()
	if len(machine) != 16 {
		return nil
	}
	// Pin the same private directory opened and locked at startup. A renamed
	// directory or a symlink must never redirect collection elsewhere.
	state, err := os.OpenRoot(w.dir)
	if err != nil {
		return err
	}
	defer state.Close()
	owner, err := w.lock.Stat()
	if err != nil {
		return err
	}
	current, err := state.Stat(".")
	if err != nil || !os.SameFile(owner, current) || !private(current) {
		return errInvalid
	}
	info, err := state.Lstat("artifacts")
	if err != nil || !info.IsDir() || !private(info) {
		return errInvalid
	}
	dir, err := state.OpenRoot("artifacts")
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || !private(st) {
		return errInvalid
	}
	var first error
	for {
		entries, err := f.ReadDir(32)
		if errors.Is(err, io.EOF) {
			return first
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			if name == active || len(name) != sha256.Size*2 || !entry.Type().IsRegular() {
				continue
			}
			sum, err := hex.DecodeString(name)
			if err != nil || hex.EncodeToString(sum) != name {
				continue
			}
			before, err := dir.Lstat(name)
			if err != nil || !before.Mode().IsRegular() || !private(before) || before.Sys().(*syscall.Stat_t).Nlink != 1 {
				continue
			}
			raw, err := readFrom(dir, name)
			if err != nil || !expiredArtifact(raw, sum, machine, now) {
				continue
			}
			if err := w.removeExpired(dir, name, before, sum); err != nil && first == nil {
				first = err
			}
		}
	}
}

func expiredArtifact(raw, sum, machine []byte, now time.Time) bool {
	digest := sha256.Sum256(raw)
	m := new(artifact.Manifest)
	if !bytes.Equal(digest[:], sum) || proto.Unmarshal(raw, m) != nil || (m.SchemaVersion != 1 && m.SchemaVersion != policy.SingBox114Schema) || !bytes.Equal(m.MachineId, machine) {
		return false
	}
	t := m.GetDesired().GetTarget()
	a := m.GetProxy().GetAccess()
	if t.GetModule() != control.Module_PROXY || !bytes.Equal(t.ResourceId, machine) || !bytes.Equal(t.AssignmentId, machine) ||
		!bytes.Equal(a.GetAssignmentId(), machine) || !a.GetFullSnapshot() || m.ExpiresAtMs <= 0 || a.ExpiresAtMs <= 0 {
		return false
	}
	return min(m.ExpiresAtMs, a.ExpiresAtMs) <= now.UnixMilli()
}

func (w *Worker) removeExpired(dir *os.Root, name string, before os.FileInfo, digest []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Execute holds this lock across load, durable checkpoint and activation.
	// An in-flight artifact has either become current, or was rejected.
	if w.stopped || w.request == nil || bytes.Equal(w.request.LocalHandle, digest) {
		return nil
	}
	info, err := dir.Lstat(name)
	if err != nil || !os.SameFile(before, info) || !private(info) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil
	}
	return dir.Remove(name)
}
