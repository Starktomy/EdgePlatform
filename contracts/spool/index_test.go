package spool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverIsolatesCorruptBatches(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, Quarantine), 0700); err != nil {
		t.Fatal(err)
	}
	valid := strings.Repeat("a", 32) + ".batch"
	corrupt := strings.Repeat("b", 32) + ".batch"
	if err := os.WriteFile(filepath.Join(dir, valid), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, corrupt), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	idx, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := idx.Recover(func(name string) (uint64, error) {
		if name == corrupt {
			return 0, nil
		}
		return 1, nil
	}); err != nil {
		t.Fatal(err)
	}
	if idx.Len() != 1 || idx.Isolated() != 1 {
		t.Fatalf("unexpected index counts: len=%d isolated=%d", idx.Len(), idx.Isolated())
	}
	if _, err := os.Stat(filepath.Join(dir, Quarantine, corrupt)); err != nil {
		t.Fatalf("expected quarantined batch: %v", err)
	}
}
