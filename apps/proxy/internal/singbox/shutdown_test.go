package singbox

import (
	"io"
	"net"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"github.com/sagernet/sing-box/adapter"
)

func TestRuntimeShutdownCapturesPartialWrite(t *testing.T) {
	for _, how := range []string{"close", "expiry"} {
		t.Run(how, func(t *testing.T) {
			q := limits.NewQuota(32)
			tr := NewTracker()
			tr.SetQuotaLimits(map[string]*limits.Quota{"u": q})
			r := &Runtime{tracker: tr, cfg: &Config{Users: []User{{Key: "u", Grant: [16]byte{1}}}, Until: time.Now().Add(time.Minute)}}
			left, right := net.Pipe()
			defer right.Close()
			conn := tr.RoutedConnection(t.Context(), left, adapter.InboundContext{User: "u"}, nil, nil)
			done := make(chan int, 1)
			go func() { n, _ := conn.Write([]byte("test")); done <- n }()
			if err := right.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(right, make([]byte, 2)); err != nil {
				t.Fatal(err)
			}
			if how == "expiry" {
				r.refreshLocked(r.cfg.Until)
			} else {
				q.Drain()
				r.Close()
			}
			records := r.TakeUsage()
			if n := <-done; n != 2 || len(records) != 1 || records[0].Download != 2 || q.Remaining() != 30 {
				t.Fatalf("bytes=%d records=%v remaining=%d", n, records, q.Remaining())
			}
			r.Close()
			if len(r.TakeUsage()) != 0 {
				t.Fatal("repeated close counted traffic twice")
			}
		})
	}
}

// The first response can still be setting up the protocol writer when a
// policy change or shutdown closes the tunnel.
type initializingWriter struct {
	net.Conn
	started, finished chan struct{}
	overlap           bool
}

func (w *initializingWriter) Write(p []byte) (int, error) {
	close(w.started)
	defer close(w.finished)
	return w.Conn.Write(p)
}

func (w *initializingWriter) Close() error {
	select {
	case <-w.finished:
	default:
		w.overlap = true
	}
	return w.Conn.Close()
}

func TestShadowsocksCloseInterruptsFirstWriteBeforeProtocolClose(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	w := &initializingWriter{Conn: left, started: make(chan struct{}), finished: make(chan struct{})}
	tr := NewTracker()
	conn := tr.RoutedConnection(t.Context(), w, adapter.InboundContext{InboundType: "shadowsocks", User: "u"}, nil, nil)
	go func() { _, _ = conn.Write([]byte("pending")) }()
	<-w.started
	done := make(chan struct{})
	go func() {
		tr.shutdown()
		close(done)
	}()
	select {
	case <-done:
		if w.overlap || tr.ActiveConnections() != 0 {
			t.Fatal("protocol closed during a write or left a connection behind")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown blocked on the protocol writer")
	}
}
