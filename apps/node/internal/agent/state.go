package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	pb "edge.local/platform/contracts/gen/control/v1"
	"golang.org/x/sys/unix"
)

type application struct {
	ID        []byte
	Seed      []byte
	CSR       []byte
	TokenHash []byte `json:",omitempty"`
}

type receipt struct {
	Job, Nonce, ID []byte
	Epoch          uint64
}

type state struct {
	CA         []byte
	Endpoints  []string
	MachineID  []byte
	Seed       []byte
	Leaf       []byte
	RenewAfter int64
	Epoch      uint64
	Receipts   []receipt    `json:",omitempty"`
	Pending    *application `json:",omitempty"`
	CDN        *workerState `json:",omitempty"`
	Proxy      *workerState `json:",omitempty"`
	Routing    *workerState `json:",omitempty"`
}

type store struct {
	dir               *os.File
	proxyDir          string
	cdnDir            string
	routingDir        string
	hostOnly          bool
	telemetrySequence atomic.Uint64
	healthMu          sync.RWMutex
	ingestReady       sync.Map // worker directory -> bool, only for configured ingestion sockets
	workerTargets     map[pb.Module]*pb.Target
	usage             *usageQueue
	access            *accessQueue
	leases            *leaseBroker
	security          *localSecurity
	state
}

var (
	errState = errors.New("invalid edge-node state")
	errWrite = errors.New("cannot persist edge-node state")
)

// Hold the directory lock for the entire command. In particular, run owns
// both the active identity and automatic renewal, including during reconnects.
func openStore(dir string, create bool) (*store, error) {
	if dir == "" {
		return nil, errors.New("missing --state")
	}
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("edge-node state is busy")
	}
	s := &store{dir: f}
	if err := s.load(create); err != nil {
		f.Close()
		return nil, err
	}
	s.rememberLoadedTargets()
	return s, nil
}

func (s *store) load(create bool) error {
	dir, err := s.dir.Stat()
	if err != nil || dir.Mode().Perm()&0022 != 0 || int(dir.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("state directory must be owned by this user and not writable by others")
	}
	name := filepath.Join(s.dir.Name(), "state.json")
	file, err := os.Lstat(name)
	if create && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !file.Mode().IsRegular() || file.Mode().Perm() != 0600 || int(file.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || file.Size() > 1<<20 {
		return errors.New("expected a private 0600 edge-node state file")
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, &s.state) != nil || len(s.CA) == 0 {
		return errState
	}
	if _, err := endpoints(s.Endpoints); err != nil {
		return errState
	}
	if s.Pending != nil && !s.Pending.valid() {
		return errState
	}
	if s.Proxy != nil && !s.Proxy.valid(s.MachineID, s.Epoch, pb.Module_PROXY) || s.CDN != nil && !s.CDN.valid(s.MachineID, s.Epoch, pb.Module_CDN) ||
		s.Routing != nil && !s.Routing.valid(s.MachineID, s.Epoch, pb.Module_ROUTING) {
		return errState
	}
	if len(s.MachineID) == 0 {
		if !create || s.Pending == nil || len(s.Pending.TokenHash) != 32 || len(s.Seed)+len(s.Leaf) != 0 || s.Epoch != 0 || len(s.Receipts) != 0 {
			return errState
		}
		return nil
	}
	if len(s.MachineID) != 16 || len(s.Seed) != ed25519.SeedSize ||
		len(s.Leaf) == 0 || s.RenewAfter <= 0 || len(s.Receipts) > maxPending ||
		(s.Pending != nil && len(s.Pending.TokenHash) != 0) {
		return errState
	}
	for _, r := range s.Receipts {
		if len(r.Job) != 16 || len(r.ID) != 16 || len(r.Nonce) != 32 || r.Epoch == 0 || r.Epoch > s.Epoch {
			return errState
		}
	}
	return nil
}

// MachineID reads the enrolled 32-character hex machine ID from state.json
// without modifying or locking the state directory.
func MachineID(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("missing --state")
	}
	name := filepath.Join(dir, "state.json")
	fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20 {
		return "", errors.New("invalid edge-node state file")
	}
	data := make([]byte, info.Size())
	if _, err := f.Read(data); err != nil {
		return "", err
	}
	var st state
	if err := json.Unmarshal(data, &st); err != nil || len(st.MachineID) != 16 {
		return "", errState
	}
	return hex.EncodeToString(st.MachineID), nil
}

// One fsync + rename transaction covers identity, pending request, session
// fencing and the bounded outbox. A reply is never sent before its commit.
func (s *store) save() error {
	data, err := json.Marshal(s.state)
	if err != nil || len(data) > 1<<20 {
		return errWrite
	}
	return atomicWrite(s.dir, "state.json", data)
}

func atomicWrite(dir *os.File, name string, data []byte) error {
	if dir == nil || name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
		return errWrite
	}
	dirFD := int(dir.Fd())
	var tmpName string
	var fd int = -1
	for range 16 {
		candidate := ".tmp-" + hex.EncodeToString(random(8))
		f, err := unix.Openat(dirFD, candidate, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err == nil {
			tmpName = candidate
			fd = f
			break
		}
		if !errors.Is(err, unix.EEXIST) {
			return errWrite
		}
	}
	if fd < 0 {
		return errWrite
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	defer func() {
		if tmpName != "" {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	written := 0
	var err error
	for written < len(data) {
		n, wErr := tmp.Write(data[written:])
		written += n
		if wErr != nil {
			err = wErr
			break
		}
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err != nil || closeErr != nil {
		return errWrite
	}
	if unix.Renameat(dirFD, tmpName, dirFD, name) != nil {
		return errWrite
	}
	tmpName = ""
	if dir.Sync() != nil {
		return errWrite
	}
	return nil
}

func random(n int) []byte {
	buf := make([]byte, n)
	rand.Read(buf)
	return buf
}

func newApplication() (*application, error) {
	p := &application{ID: random(16), Seed: random(ed25519.SeedSize)}
	var err error
	p.CSR, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, ed25519.NewKeyFromSeed(p.Seed))
	if err != nil {
		return nil, errors.New("cannot create certificate request")
	}
	return p, nil
}

func (p *application) valid() bool {
	csr, err := x509.ParseCertificateRequest(p.CSR)
	return len(p.ID) == 16 && len(p.Seed) == ed25519.SeedSize && err == nil &&
		csr.CheckSignature() == nil &&
		ed25519.NewKeyFromSeed(p.Seed).Public().(ed25519.PublicKey).Equal(csr.PublicKey)
}

func endpoints(groups ...[]string) ([]string, error) {
	var result []string
	for _, list := range groups {
		for _, addr := range list {
			host, port, err := net.SplitHostPort(addr)
			n, portErr := strconv.ParseUint(port, 10, 16)
			if err != nil || portErr != nil || n == 0 || host == "" || len(host) > 253 ||
				strings.ContainsAny(host, "/?@#\\% \r\n\t") || (strings.Contains(host, ":") && net.ParseIP(host) == nil) {
				return nil, errors.New("expected host:port endpoints")
			}
			if !slices.Contains(result, addr) {
				if len(result) == 32 {
					return nil, errors.New("too many control endpoints")
				}
				result = append(result, addr)
			}
		}
	}
	if len(result) == 0 {
		return nil, errors.New("expected 1 to 32 control endpoints")
	}
	return result, nil
}
