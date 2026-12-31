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
	"golang.org/x/sys/unix"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// localSecurity owns its own timer so journal ingestion and kernel
// reconciliation continue when every API replica is unreachable.
type localSecurity struct {
	dir                 *os.File
	machine, cdn, proxy string
	mu                  sync.Mutex
	helperSeen          bool
	last                sec.Report
	pending             *guard.Input
	wake                chan struct{}
}

func (s *store) startSecurity() *localSecurity {
	g := &localSecurity{dir: s.dir, machine: hex.EncodeToString(s.MachineID), cdn: s.cdnDir, proxy: s.proxyDir, wake: make(chan struct{}, 1)}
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

func (g *localSecurity) isHelperRequired() bool {
	g.mu.Lock()
	seen := g.helperSeen
	g.mu.Unlock()
	return seen || helperRequired()
}
func helperRequired() bool {
	if _, err := os.Lstat(guard.Socket); !errors.Is(err, os.ErrNotExist) {
		return true
	}
	if _, err := os.Lstat("/etc/systemd/system/sockets.target.wants/edge-node-security.socket"); !errors.Is(err, os.ErrNotExist) {
		return true
	}
	if _, err := os.Lstat("/etc/runlevels/default/edge-node-security"); !errors.Is(err, os.ErrNotExist) {
		return true
	}
	matches, err := filepath.Glob("/etc/runlevels/*/edge-node-security")
	return err != nil || len(matches) > 0
}

func (g *localSecurity) takePending() guard.Input {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending == nil {
		return guard.Input{}
	}
	out := *g.pending
	g.pending = nil
	return out
}

func (g *localSecurity) queuePending(in guard.Input) {
	g.mu.Lock()
	if g.pending == nil {
		cp := in
		cp.Ack = append([]string(nil), in.Ack...)
		g.pending = &cp
	} else {
		if in.Envelope != nil {
			g.pending.Envelope = in.Envelope
		}
		for _, id := range in.Ack {
			if len(g.pending.Ack) >= sec.MaxEvents {
				break
			}
			g.pending.Ack = append(g.pending.Ack, id)
		}
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

func (g *localSecurity) applyHelperReport(r sec.Report, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err == nil {
		g.helperSeen = true
		if r.Revision > g.last.Revision {
			g.last.Revision = r.Revision
		}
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
		if errors.Is(err, os.ErrNotExist) && !g.helperSeen && !helperRequired() {
			flag = "off"
		}
		g.last.Firewall = flag
		g.last.Journal = flag
		g.last.XDP = flag
		g.last.Events = nil
	}
}

func (g *localSecurity) run(ctx context.Context) {
	tick := time.NewTimer(10 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		in := g.takePending()
		r, err := helper(ctx, in)
		g.applyHelperReport(r, err)
		tick.Reset(10 * time.Second)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-g.wake:
		}
	}
}

// Never follow a link, block on a FIFO or trust the size advertised by a
// worker-controlled file before opening its descriptor.
func filterFileAt(dir *os.File, name string, maxBytes int64) ([]byte, time.Time) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, time.Time{}
	}
	f := os.NewFile(uintptr(fd), name)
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

func filterFile(dir, name string, maxBytes int64) ([]byte, time.Time) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, time.Time{}
	}
	defer f.Close()
	return filterFileAt(f, name, maxBytes)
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
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "error"
	}
	defer f.Close()
	if previous, _ := filterFileAt(f, sec.File, 65536); !bytes.Equal(previous, raw) {
		if atomicWrite(f, sec.File, raw) != nil {
			return "error"
		}
	}
	ack, mtime := filterFileAt(f, sec.Ack, 128)
	age := time.Since(mtime)
	if string(ack) == doc.Acknowledgement() && age >= 0 && age < 45*time.Second {
		return "ready"
	}
	return "pending"
}

// The caller acknowledges only the events in the final, successful report
// and only after normal policy signature and helper verification.
func syncSecurityReport(ctx context.Context, client pb.MachineControlClient, session *pb.Session, r *sec.Report) (*pb.SecuritySnapshot, error) {
	for attempt := 0; ; attempt++ {
		raw, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		reply, err := client.SyncSecurity(ctx, &pb.SecurityReport{Session: session, ReportJson: raw})
		if status.Code(err) != codes.AlreadyExists || len(r.Events) == 0 {
			return reply, err
		}
		// New servers name conflicting IDs. Retain these in the local journal and
		// drain the rest. For legacy servers or a second conflict request policy alone.
		var unaffected []sec.Event
		if attempt == 0 {
			conflicts := map[string]bool{}
			for _, detail := range status.Convert(err).Details() {
				if failure, ok := detail.(*errdetails.PreconditionFailure); ok {
					for _, v := range failure.Violations {
						if v.Type == "SECURITY_EVENT_CONFLICT" {
							conflicts[v.Subject] = true
						}
					}
				}
			}
			if len(conflicts) > 0 {
				for _, event := range r.Events {
					if !conflicts[event.ID] {
						unaffected = append(unaffected, event)
					}
				}
			}
		}
		r.Events = unaffected
	}
}

func (g *localSecurity) sync(ctx context.Context, client pb.MachineControlClient, session *pb.Session) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		g.mu.Lock()
		r := g.last
		g.mu.Unlock()
		call, cancel := context.WithTimeout(ctx, 4*time.Second)
		reply, err := syncSecurityReport(call, client, session, &r)
		cancel()
		if err == nil && reply != nil {
			e := sec.Envelope{Data: reply.PlanJson, Signature: reply.Signature}
			if p, err := e.Verify(reply.PublicKey, g.machine, r.Revision, time.Now()); err == nil {
				in := guard.Input{Envelope: &e}
				for _, ev := range r.Events {
					in.Ack = append(in.Ack, ev.ID)
				}
				// When the root security helper is active, require it to accept
				// the envelope against its pinned key before publishing to workers
				// or advancing local revision state.
				trustedByHelper := true
				if g.isHelperRequired() {
					if hr, hErr := helper(ctx, in); hErr == nil {
						g.applyHelperReport(hr, nil)
						in = guard.Input{}
					} else {
						trustedByHelper = false
					}
				}
				if trustedByHelper {
					if in.Envelope != nil || len(in.Ack) > 0 {
						g.queuePending(in)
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
						g.last.Revision = max(g.last.Revision, p.Revision)
						g.mu.Unlock()
					}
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
