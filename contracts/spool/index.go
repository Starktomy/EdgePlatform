// Package spool indexes private queues of immutable, acknowledged batch files.
// Only the owner of a queue directory may create or retire its files.
package spool

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
)

const (
	MaxPending  = 4096
	MaxBytes    = 512 << 20
	PageCount   = 64
	PageBytes   = 8 << 20
	DiskReserve = 64 << 20
	Quarantine  = "quarantine"
)

var ErrFull = errors.New("batch queue at capacity")

type entry struct {
	name  string
	size  int64
	order uint64
}

type Index struct {
	mu       sync.Mutex
	dir      string
	pending  []entry
	bytes    int64
	isolated int
}

// Open streams directory metadata. Legacy queues above the admission limit
// are still readable. Isolated batches count towards the same disk budget.
func Open(dir string) (*Index, error) {
	idx := &Index{dir: dir}
	for _, folder := range []string{Quarantine, ""} {
		f, err := os.Open(filepath.Join(dir, folder))
		if err != nil {
			return nil, err
		}
		err = idx.scan(f, folder == Quarantine)
		_ = f.Close()
		if err != nil {
			return nil, err
		}
	}
	idx.sort()
	return idx, nil
}

func (i *Index) scan(f *os.File, isolated bool) error {
	for {
		entries, err := f.ReadDir(128)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, d := range entries {
			name := d.Name()
			if d.IsDir() || (!isolated && (len(name) != 32+len(".batch") || filepath.Ext(name) != ".batch")) {
				continue
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			i.bytes += info.Size()
			if isolated {
				i.isolated++
				continue
			}
			i.pending = append(i.pending, entry{name, info.Size(), uint64(info.ModTime().UnixNano())})
		}
	}
}

func (i *Index) sort() {
	sort.Slice(i.pending, func(a, b int) bool {
		left, right := i.pending[a], i.pending[b]
		if left.order != right.order {
			return left.order < right.order
		}
		return left.name < right.name
	})
}

// Recover runs before producers start. order returns the producer sequence,
// or zero for a corrupt batch. An I/O failure never discards a valid batch.
func (i *Index) Recover(order func(string) (uint64, error)) error {
	retained := i.pending[:0]
	isolatedAny := false
	for _, e := range i.pending {
		seq, err := order(e.name)
		if err != nil {
			return err
		}
		if seq == 0 {
			if err = i.isolate(e.name); err != nil {
				return err
			}
			isolatedAny = true
			continue
		}
		e.order = seq
		retained = append(retained, e)
	}
	if isolatedAny {
		if err := SyncDir(filepath.Join(i.dir, Quarantine)); err != nil {
			return err
		}
		if err := SyncDir(i.dir); err != nil {
			return err
		}
	}
	i.pending = retained
	i.sort()
	return nil
}

// Replay visits only records beyond the last durable meter checkpoint.
func (i *Index) Replay(after uint64, visit func(string) error) error {
	for _, e := range i.pending {
		if e.order > after {
			if err := visit(e.name); err != nil {
				return err
			}
		}
	}
	return nil
}

// Check reserves headroom for other state files on the same filesystem.
// The queue owner serializes the full check, durable write and Add sequence.
func (i *Index) Check(size int64) error {
	i.mu.Lock()
	full := len(i.pending)+i.isolated >= MaxPending || size < 0 || i.bytes > MaxBytes-size
	i.mu.Unlock()
	if full {
		return ErrFull
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(i.dir, &st); err != nil {
		return err
	}
	if st.Bsize <= 0 || st.Bavail <= (uint64(DiskReserve+size)/uint64(st.Bsize)) {
		return ErrFull
	}
	return nil
}

func (i *Index) Add(name string, size int64) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.pending = append(i.pending, entry{name: name, size: size})
	i.bytes += size
}

func (i *Index) Page() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	var size int64
	names := make([]string, 0, min(PageCount, len(i.pending)))
	for _, e := range i.pending {
		if len(names) == PageCount || len(names) > 0 && size+e.size > PageBytes {
			break
		}
		names = append(names, e.name)
		size += e.size
	}
	return names
}

func (i *Index) Isolated() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.isolated
}

func (i *Index) Len() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.pending)
}

func (i *Index) isolate(name string) error {
	dir := filepath.Join(i.dir, Quarantine)
	dst := filepath.Join(dir, name)
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		dst += "." + rand.Text()
	}
	if err := os.Rename(filepath.Join(i.dir, name), dst); err != nil {
		return err
	}
	i.isolated++
	if _, err := hex.DecodeString(name[:32]); err == nil {
		log.Printf("retained quarantined batch %s", name[:32])
	} else {
		log.Print("retained quarantined batch with invalid name")
	}
	return nil
}

func (i *Index) Retire(name string, isolate bool) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	for j, e := range i.pending {
		if e.name != name {
			continue
		}
		if isolate {
			if err := i.isolate(name); err != nil {
				return err
			}
		} else {
			if err := os.Remove(filepath.Join(i.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			i.bytes -= e.size
		}
		if j == 0 {
			i.pending[0] = entry{}
			i.pending = i.pending[1:]
		} else {
			i.pending = append(i.pending[:j], i.pending[j+1:]...)
		}
		if isolate {
			if err := SyncDir(filepath.Join(i.dir, Quarantine)); err != nil {
				return err
			}
		}
		return SyncDir(i.dir)
	}
	return nil
}

func SyncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
