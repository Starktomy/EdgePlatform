package worker

import (
	"context"
	sec "edge.local/platform/contracts/security"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

type denySnapshot struct {
	revision uint64
	machine  string
	blocked  map[netip.Prefix]int64
}

func (w *Worker) sourceDenied(ip netip.Addr) bool {
	p := w.security.Load()
	if p == nil {
		return false
	}
	now := time.Now().Unix()
	for prefix, end := range p.blocked {
		if end > now && prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}
func (w *Worker) loadFilter(heartbeat bool) {
	data, err := readPrivateLimit(w.dir, sec.File, 65536)
	if err != nil {
		return
	}
	var f sec.Filter
	if sec.Decode(data, &f) != nil || !f.Valid() {
		return
	}
	prev := w.security.Load()
	if prev != nil {
		if f.Revision < prev.revision || f.Machine != prev.machine {
			return
		}
		if f.Revision == prev.revision && !heartbeat {
			return
		}
	}
	next := &denySnapshot{revision: f.Revision, machine: f.Machine, blocked: make(map[netip.Prefix]int64)}
	for _, s := range f.Sources {
		p := netip.MustParsePrefix(s.Source)
		next.blocked[p] = max(next.blocked[p], s.Expires)
	}
	w.security.Store(next)
	ack, err := os.CreateTemp(w.dir, ".security-*")
	if err != nil {
		return
	}
	defer os.Remove(ack.Name())
	_, err = ack.WriteString(f.Acknowledgement())
	if ack.Close() == nil && err == nil {
		_ = os.Rename(ack.Name(), filepath.Join(w.dir, sec.Ack))
	}
}
func (w *Worker) filterLoop(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.loadFilter(i%10 == 0)
		}
	}
}
