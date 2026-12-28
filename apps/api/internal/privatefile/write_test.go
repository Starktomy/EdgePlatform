package privatefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	for _, tc := range []struct {
		name string
		path string
		data []byte
		mode os.FileMode
	}{
		{"relative", "secret", []byte("value"), 0600},
		{"empty", path, nil, 0600},
		{"wrong mode", path, []byte("value"), 0640},
		{"shared parent", filepath.Join(dir, "missing", "secret"), []byte("value"), 0600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CreateAtomic(tc.path, tc.data, tc.mode); err == nil {
				t.Fatal("invalid atomic write accepted")
			}
		})
	}
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	if err := CreateAtomic(path, []byte("value"), 0600); err == nil {
		t.Fatal("writable parent directory accepted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}

	if err := CreateAtomic(path, []byte("first"), 0400); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0400 || !info.Mode().IsRegular() {
		t.Fatalf("created file metadata: %v, %v", info, err)
	}
	if got, err := Read(path); err != nil || string(got) != "first" {
		t.Fatal("created private file unreadable", err)
	}
	if err := CreateAtomic(path, []byte("second"), 0600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing file error = %v", err)
	}
	if got, err := Read(path); err != nil || string(got) != "first" {
		t.Fatal("rejected write modified existing secret", err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := CreateAtomic(link, []byte("value"), 0600); err == nil {
		t.Fatal("symlink target accepted")
	}
	if target, err := os.Readlink(link); err != nil || target != path {
		t.Fatal("symlink was replaced")
	}
}
