// Package privatefile reads and atomically creates secrets owned by the local
// service account.
package privatefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const maxSize = 64 << 10

// Read opens the final component once, without following symlinks. Check the
// open descriptor before reading so replacement cannot bypass the mode check.
func Read(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("private file must use an absolute path")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() || (st.Mode() != 0400 && st.Mode() != 0600) {
		return nil, errors.New("expected a regular private file owned by the service with mode 0400 or 0600")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(b) == 0 || len(b) > maxSize {
		return nil, errors.New("cannot read a private file of 1 to 65536 bytes")
	}
	return b, nil
}
