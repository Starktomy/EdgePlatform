package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	guard "edge.local/platform/apps/node/internal/security"
	pb "edge.local/platform/contracts/gen/control/v1"
	sec "edge.local/platform/contracts/security"
)

// localSecurity owns its own timer so journal ingestion and kernel
// reconciliation continue when every API replica is unreachable.
type localSecurity struct {
	dir                 *os.File
	machine, cdn, proxy string
	mu                  sync.Mutex
	last                sec.Report
	next                chan guard.Input
}

func (s *store) startSecurity() *localSecurity {
	g := &localSecurity{dir: s.dir, machine: hex.EncodeToString(s.MachineID), cdn: s.cdnDir, proxy: s.proxyDir, next: make(chan guard.Input, 1)}
	g.last = sec.Report{Version: 1, Firewall: "off", XDP: "off", Journal: "off", Proxy: "off", CDN: "off"}
	if b, err := os.ReadFile(filepath.Join(s.dir.Name(), "security.revision")); err == nil {
		g.last.Revision, _ = strconv.ParseUint(string(b), 10, 64)
	}
	return g
}
func helper(ctx context.Context, in guard.Input) (sec.Report, error) {
	var r sec.Report
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(ctx, "unix", guard.Socket)
	if err != nil {
		return r, err
	}
	defer conn.Close()
	done := context.AfterFunc(ctx, func() { conn.Close() })
	defer done()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err = json.NewEncoder(conn).Encode(in); err != nil {
		return r, err
	}
	if err = conn.(*net.UnixConn).CloseWrite(); err != nil {
		return r, err
	}
	data, err := io.ReadAll(io.LimitReader(conn, 131073))
	if err != nil || sec.Decode(data, &r) != nil || !r.Valid(time.Now()) {
		return r, sec.ErrInvalid
	}
	return r, nil
}
func (g *localSecurity) run(ctx context.Context) {
	tick := time.NewTimer(10 * time.Second)
	defer tick.Stop()
	var in guard.Input
	for ctx.Err() == nil {
		r, err := helper(ctx, in)
		g.mu.Lock()
		if err == nil {
			if r.Revision < g.last.Revision {
				if r.Firewall == "ready" {
					r.Firewall = "pending"
				}
				if r.XDP == "ready" || r.XDP == "observe" {
					r.XDP = "pending"
				}
			}
			g.last.Firewall = r.Firewall
			g.last.Journal = r.Journal
			g.last.XDP = r.XDP
			g.last.Events = r.Events
			g.last.Observed = r.Observed
			g.last.Dropped = r.Dropped
			g.last.Lost = r.Lost
		} else {
			flag := "error"
			if errors.Is(err, os.ErrNotExist) {
				flag = "off"
			}
			g.last.Firewall = flag
			g.last.Journal = flag
			g.last.XDP = flag
			g.last.Events = nil
		}
		g.mu.Unlock()
		tick.Reset(10 * time.Second)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			in = guard.Input{}
		case in = <-g.next:
		}
	}
}

// Never follow a link, block on a FIFO or trust the size advertised by a
// worker-controlled file before opening its descriptor.
func filterFile(dir, name string, maxBytes int64) ([]byte, time.Time) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, time.Time{}
	}
	defer f.Close()
	m, err := f.Stat()
	if err != nil || !m.Mode().IsRegular() || m.Mode().Perm() != 0600 || m.Size() > maxBytes || int(m.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return nil, time.Time{}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(b)) > maxBytes {
		return nil, time.Time{}
	}
	return b, m.ModTime()
}

// A worker acknowledges after loading the atomic file. An old, absent or
// stopped worker must never be reported as verified just because a write succeeded.
func publishFilter(dir, service string, p sec.Plan) string {
	if dir == "" {
		return "off"
	}
	doc := sec.Filter{Revision: p.Revision, Machine: p.Machine, Sources: []sec.Denied{}}
	for _, r := range p.Rules {
		if r.Action == "deny" && r.Applies(service) {
			doc.Sources = append(doc.Sources, sec.Denied{Source: r.Source, Expires: r.Expires})
		}
	}
	raw, _ := json.Marshal(doc)
	f, err := os.Open(dir)
	if err != nil {
		return "error"
	}
	defer f.Close()
	if previous, _ := filterFile(dir, sec.File, 65536); !bytes.Equal(previous, raw) {
		if atomicWrite(f, sec.File, raw) != nil {
			return "error"
		}
	}
	ack, mtime := filterFile(dir, sec.Ack, 128)
	age := time.Since(mtime)
	if string(ack) == doc.Acknowledgement() && age >= 0 && age < 45*time.Second {
		return "ready"
	}
	return "pending"
}
func (g *localSecurity) sync(ctx context.Context, client pb.MachineControlClient, session *pb.Session) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		g.mu.Lock()
		r := g.last
		g.mu.Unlock()
		raw, _ := json.Marshal(r)
		call, cancel := context.WithTimeout(ctx, 4*time.Second)
		reply, err := client.SyncSecurity(call, &pb.SecurityReport{Session: session, ReportJson: raw})
		cancel()
		if err == nil && reply != nil {
			e := sec.Envelope{Data: reply.PlanJson, Signature: reply.Signature}
			if p, err := e.Verify(reply.PublicKey, g.machine, r.Revision, time.Now()); err == nil {
				in := guard.Input{Envelope: &e}
				for _, ev := range r.Events {
					in.Ack = append(in.Ack, ev.ID)
				}
				select {
				case g.next <- in:
				default:
				}
				cdn := publishFilter(g.cdn, "cdn", p)
				proxy := publishFilter(g.proxy, "proxy", p)
				if p.Revision == r.Revision || atomicWrite(g.dir, "security.revision", []byte(strconv.FormatUint(p.Revision, 10))) == nil {
					g.mu.Lock()
					if p.Revision != g.last.Revision {
						if g.last.Firewall == "ready" {
							g.last.Firewall = "pending"
						}
						if g.last.XDP == "ready" || g.last.XDP == "observe" {
							g.last.XDP = "pending"
						}
					}
					g.last.CDN = cdn
					g.last.Proxy = proxy
					g.last.Revision = p.Revision
					g.mu.Unlock()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
