package privatefile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRead(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "secret")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, data := range [][]byte{nil, make([]byte, maxSize+1)} {
		write(data)
		if _, err := Read(file); err == nil {
			t.Fatal("invalid size accepted")
		}
	}
	write([]byte("test\n"))
	link, fifo := file+".link", file+".fifo"
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"relative", dir, link, fifo} {
		if _, err := Read(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	for _, mode := range []os.FileMode{0640, 0604, 0700, 0400, 0600} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		got, err := Read(file)
		if valid := mode == 0400 || mode == 0600; valid != (err == nil) || valid && string(got) != "test\n" {
			t.Fatalf("mode %o error %v", mode, err)
		}
	}
}
