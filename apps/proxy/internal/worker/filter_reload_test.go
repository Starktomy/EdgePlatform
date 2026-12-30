package worker

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sec "edge.local/platform/contracts/security"
)

func TestConcurrentFilterReload(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	peer, other := net.Pipe()
	defer peer.Close()
	defer other.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := &account{user: "u", principal: "p", generation: 1, until: time.Now().Add(time.Hour)}
	c := &connection{client: peer, cancel: cancel, ctx: ctx, source: netip.MustParseAddr("192.0.2.1"), listener: l, account: a}
	k := l.Addr().String()
	w := &Worker{
		dir: t.TempDir(),
		config: &configuration{
			ports:       map[string]string{k: "http"},
			byPrincipal: map[string]*account{"p": a},
		},
		connections: map[*connection]struct{}{c: {}},
		listeners:   map[string]net.Listener{k: l},
	}
	w.setExpiry(c, a)
	data, _ := json.Marshal(sec.Filter{Machine: strings.Repeat("ab", 16), Revision: 2, Sources: []sec.Denied{{Source: "192.0.2.0/24", Expires: time.Now().Unix() + 60}}})
	must(t, os.WriteFile(filepath.Join(w.dir, sec.File), data, 0600))
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.loadFilter(false)
	}()
	for i := 0; i < 3000; i++ {
		w.mu.Lock()
		w.activate(w.config, w.listeners)
		w.mu.Unlock()
	}
	<-done
	c.timer.Stop()
	if ctx.Err() == nil {
		t.Fatal("filter was not applied")
	}
}
