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
	hosts    map[netip.Addr]int64
	cidrs    map[netip.Prefix]int64
}

func (w *Worker) sourceDenied(ip netip.Addr) bool {
	p := w.security.Load()
	if p == nil {
		return false
	}
	ip = ip.Unmap()
	now := time.Now().Unix()
	if end := p.hosts[ip]; end > now {
		return true
	}
	for prefix, end := range p.cidrs {
		if end > now && prefix.Contains(ip) {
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
	next := &denySnapshot{
		revision: f.Revision,
		machine:  f.Machine,
		hosts:    make(map[netip.Addr]int64),
		cidrs:    make(map[netip.Prefix]int64),
	}
	for _, s := range f.Sources {
		p := netip.MustParsePrefix(s.Source)
		if p.Bits() == p.Addr().BitLen() {
			addr := p.Addr().Unmap()
			next.hosts[addr] = max(next.hosts[addr], s.Expires)
		} else {
			next.cidrs[p] = max(next.cidrs[p], s.Expires)
		}
	}
	w.security.Store(next)
	w.mu.Lock()
	// Connection ownership, expiry timers and the release callback are guarded by w.mu.
	for c := range w.connections {
		if c.source.IsValid() && w.sourceDenied(c.source) {
			c.close()
			delete(w.connections, c)
		}
	}
	sb := w.singbox
	w.mu.Unlock()
	if sb != nil {
		sb.CloseDenied(w.sourceDenied)
	}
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
