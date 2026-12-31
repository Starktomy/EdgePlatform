package worker

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"edge.local/platform/apps/proxy/internal/singbox"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const stateFile = "active.json"

type checkpoint struct {
	Request            []byte                       `json:"execute"`
	Result             []byte                       `json:"result"`
	Generations        map[string]uint64            `json:"generations"`
	SingboxGenerations map[string]uint64            `json:"singbox_generations,omitempty"`
	SingboxGrants      map[string]subscriptionScope `json:"singbox_grants,omitempty"`
	Revocations        map[string]uint64            `json:"revocations,omitempty"`
}

func private(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}

func ensurePrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || !private(info) {
		return errors.New("worker directory must be private and owned by this user")
	}
	return nil
}

func readPrivate(dir, name string) ([]byte, error) {
	return readPrivateLimit(dir, name, 4<<20)
}

func readPrivateLimit(dir, name string, limit int) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readFromLimit(root, name, limit)
}

func readFrom(root *os.Root, name string) ([]byte, error) {
	return readFromLimit(root, name, 4<<20)
}

func readFromLimit(root *os.Root, name string, limit int) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !private(info) {
		return nil, errInvalid
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !private(opened) {
		return nil, errInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(raw) > limit {
		return nil, errInvalid
	}
	return raw, nil
}

func (w *Worker) persist(cp checkpoint) error {
	data, err := json.Marshal(cp)
	if err != nil || len(data) > 4<<20 {
		return errInvalid
	}
	f, err := os.CreateTemp(w.dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(w.dir, stateFile)); err != nil {
		return err
	}
	if err := w.lock.Sync(); err != nil {
		// Rename succeeded. Serving the old state after an uncertain commit
		// could revive revoked credentials, so shut the data plane down.
		w.stopLocked()
		return err
	}
	return nil
}

func (w *Worker) restore() error {
	data, err := readPrivate(w.dir, stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var cp checkpoint
	req := new(local.ExecuteRequest)
	result := new(control.Result)
	if json.Unmarshal(data, &cp) != nil || proto.Unmarshal(cp.Request, req) != nil ||
		proto.Unmarshal(cp.Result, result) != nil || result.State != control.ResultState_VERIFIED ||
		!proto.Equal(result.Active, req.GetInstruction().GetDesired()) || len(result.ReceiptId) != 16 ||
		!bytes.Equal(result.OperationId, req.GetInstruction().GetOperationId()) || cp.Generations == nil {
		return errInvalid
	}
	cfg, err := w.load(req, true)
	if err != nil {
		return err
	}
	// A verified snapshot is written only after the local grant ledger.
	// Losing the latter must never restore the original issued amount.
	for _, plan := range cfg.quotaPlans {
		if !w.quotaLedger.inherited[plan.id] {
			return errInvalid
		}
	}
	w.sbGrants = cp.SingboxGrants
	w.generations = cp.Generations
	if cfg.singbox != nil {
		// An initial deny-all snapshot serializes an empty map as absent.
		if cp.SingboxGenerations == nil {
			cp.SingboxGenerations = make(map[string]uint64)
		}
		for _, user := range cfg.singbox.Users {
			key := hex.EncodeToString(user.Principal[:])
			scope := cp.SingboxGrants[key]
			if cp.SingboxGenerations[key] != user.Generation || scope.Revision != user.EntitlementRevision ||
				scope.Revision != 0 && (!scope.matches(user) || scope.Materials[user.Protocol] != materialDigest(user)) {
				return errInvalid
			}
			if user.Generation <= cp.Revocations[hex.EncodeToString(user.Credential[:])] {
				return errInvalid
			}
		}
		w.request, w.result = req, result
		w.config, w.singbox = cfg, nil
		w.sbGenerations, w.sbRevocations = cp.SingboxGenerations, cp.Revocations
		if w.sbRevocations == nil {
			w.sbRevocations = make(map[string]uint64)
		}
		if err = w.commitQuotasLocked(cfg, time.Now()); err != nil {
			return err
		}
		if cfg.singbox.MissingTLS() || !time.Now().Before(cfg.until) {
			return nil
		}
		w.singbox, err = singbox.New(cfg.singbox, w.singboxTarget(), time.Now())
		if err != nil {
			return err
		}
		return nil
	}
	for id, a := range cfg.byPrincipal {
		if cp.Generations[id] != a.generation {
			return errInvalid
		}
	}
	w.request, w.result = req, result
	w.config = cfg
	if cp.SingboxGenerations != nil {
		w.sbGenerations = cp.SingboxGenerations
	}
	if cp.Revocations != nil {
		w.sbRevocations = cp.Revocations
	}
	if err = w.commitQuotasLocked(cfg, time.Now()); err != nil {
		return err
	}
	if !time.Now().Before(cfg.until) {
		return nil
	}
	listeners, err := w.prepare(cfg)
	if err != nil {
		return err
	}
	w.activate(cfg, listeners)
	return nil
}

// Open pins a single explicit IPv4 loopback origin for this process. No
// artifact field or remote request can change it.
func Open(dir, target string) (*Worker, error) {
	addr, err := netip.ParseAddrPort(target)
	if err != nil || addr.Addr() != loopback || addr.Port() == 0 || addr.String() != target || dir == "" {
		return nil, errors.New("expected a private state directory and a literal 127.0.0.1:PORT origin")
	}
	return openWorker(dir, addr, false)
}

// OpenPublic authorizes public destinations locally. A control snapshot alone
// cannot change this boundary or expose a non-loopback listener.
func OpenPublic(dir string) (*Worker, error) {
	if dir == "" {
		return nil, errors.New("expected a private state directory")
	}
	return openWorker(dir, netip.AddrPort{}, true)
}

func openWorker(dir string, addr netip.AddrPort, public bool) (*Worker, error) {
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	if err := ensurePrivateDir(filepath.Join(dir, "artifacts")); err != nil {
		return nil, err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("worker state already in use")
	}
	usage, err := newUsageStore(dir, time.Now())
	if err != nil {
		lock.Close()
		return nil, err
	}
	ownerSettings, err := loadSettings(dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	quotaState, err := newQuotaLedger(dir, usage, time.Now())
	if err != nil {
		lock.Close()
		return nil, err
	}
	w := &Worker{dir: dir, lock: lock, target: addr, public: public, listeners: make(map[string]net.Listener), hashing: make(chan struct{}, 4), changed: make(chan struct{}, 1),
		connections: make(map[*connection]struct{}), generations: make(map[string]uint64), sbGenerations: make(map[string]uint64),
		sbRevocations: make(map[string]uint64), usage: usage, settings: ownerSettings, quotaLedger: quotaState,
		quotas: make(map[[16]byte]*limits.Quota), limitTable: limits.NewTable()}
	w.leases, err = newLeaseClient(w.dir)
	if err != nil {
		lock.Close()
		return nil, err
	}
	w.loadFilter(true)
	w.limitTable.SetLeaseAcquirer(w.leases.acquire)
	w.mu.Lock()
	err = w.restore()
	w.mu.Unlock()
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

type privateListener struct{ *net.UnixListener }

func (l privateListener) Accept() (net.Conn, error) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := c.SyscallConn()
		var cred *syscall.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
		}
		if err == nil && cred != nil && cred.Uid == uint32(os.Geteuid()) {
			return c, nil
		}
		c.Close()
	}
}

func (w *Worker) Serve(ctx context.Context) error {
	path := filepath.Join(w.dir, "worker.sock")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 || !private(info) {
			return errors.New("unsafe socket path")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chmod(path, 0600); err != nil {
		return err
	}
	server := grpc.NewServer(grpc.MaxRecvMsgSize(64<<10), grpc.MaxConcurrentStreams(16))
	local.RegisterWorkloadServer(server, w)
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	maintenance, cancel := context.WithCancel(ctx)
	filterDone := make(chan struct{})
	go func() { defer close(filterDone); w.filterLoop(maintenance) }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.collectLoop(maintenance)
	}()
	usageDone := make(chan struct{})
	go func() {
		defer close(usageDone)
		w.usageLoop(maintenance)
	}()
	err = server.Serve(privateListener{l})
	cancel()
	<-done
	<-usageDone
	<-filterDone
	if ctx.Err() != nil {
		return nil
	}
	return err
}
