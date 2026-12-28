package privatefile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// CreateAtomic creates path with exact permissions 0400 or 0600. It writes and
// syncs a temporary file in the same directory, then publishes it with a hard
// link so an existing file is never replaced and callers cannot observe a
// partially written secret.
func CreateAtomic(path string, data []byte, mode os.FileMode) (err error) {
	if !filepath.IsAbs(path) || filepath.Base(path) == string(filepath.Separator) {
		return errors.New("private file must use an absolute path")
	}
	if mode != 0400 && mode != 0600 {
		return errors.New("private file mode must be 0400 or 0600")
	}
	if len(data) == 0 || len(data) > maxSize {
		return errors.New("private file content must be 1 to 65536 bytes")
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("private file parent must be a real directory without group or world write permission")
	}
	if target, err := os.Lstat(path); err == nil {
		if target.Mode()&os.ModeSymlink != 0 || !target.Mode().IsRegular() {
			return errors.New("private file target must not be a symlink or special file")
		}
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".private-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if err = tmp.Chmod(mode); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Link(tmpName, path); err != nil {
		return err
	}
	if err = os.Remove(tmpName); err != nil {
		return err
	}
	dir, err := os.OpenFile(parent, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
