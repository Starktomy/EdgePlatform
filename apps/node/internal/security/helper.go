package security

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	sec "edge.local/platform/contracts/security"
	"golang.org/x/sys/unix"
)

const (
	Socket     = "/run/edge-node-security.sock"
	configPath = "/etc/edge-node/security.json"
	workDir    = "/var/lib/edge-security"
	statePath  = workDir + "/state.json"
)

type Input struct {
	Envelope *sec.Envelope `json:"envelope,omitempty"`
	Ack      []string      `json:"ack,omitempty"`
}

// Worker units share the edge-node Unix group. Authorize the socket peer
// with kernel credentials and its systemd cgroup, including when a worker
// started before the optional socket was installed.
func controllerGroup(raw string) bool {
	for line := range strings.SplitSeq(raw, "\n") {
		fields := strings.SplitN(line, ":", 3)
		if len(fields) == 3 && (fields[0] == "0" && fields[1] == "" || fields[1] == "name=systemd") && fields[2] == "/system.slice/edge-node.service" {
			return true
		}
	}
	return false
}

func controllerPeer(fd int) bool {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Pid <= 0 || cred.Uid == 0 {
		return false
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(int(cred.Pid)) + "/cgroup")
	return err == nil && controllerGroup(string(data))
}
func trusted(path string) bool {
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && st.Uid == 0 && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0022 == 0
}

func readTrustedFile(path string, maxBytes int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 || st.Size > maxBytes {
		return nil, sec.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, sec.ErrInvalid
	}
	return data, nil
}
func save(s *State) error {
	f, err := os.CreateTemp(workDir, ".guard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err != nil || e != nil {
		return errors.Join(err, e)
	}
	if err = os.Rename(f.Name(), statePath); err != nil {
		return err
	}
	d, err := os.Open(workDir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *State) reconcile(ctx context.Context, c Config, in Input, now time.Time, restore bool, logs *logRelay) (sec.Report, error) {
	r := sec.Report{Version: 1, Firewall: "off", XDP: "off", Journal: "off", CDN: "off", Proxy: "off"}
	if c.validate() != nil || len(in.Ack) > sec.MaxEvents || s.Plan.Revision > 0 && s.Plan.Machine != c.Machine {
		return r, sec.ErrInvalid
	}
	if in.Envelope != nil {
		pub, _ := hex.DecodeString(c.PublicKey)
		p, err := in.Envelope.Verify(pub, c.Machine, s.Plan.Revision, now)
		if err != nil || p.Issued < s.Plan.Issued {
			return r, sec.ErrInvalid
		}
		s.Plan = p
	}
	r.Revision = s.Plan.Revision
	s.expire(now.Unix(), in.Ack)
	// Keep the evidence, but never reinstate a locally revoked SSH limit.
	if !c.AutomaticSSH {
		clear(s.Bans)
	}
	before := len(s.Pending)
	if c.Journal {
		r.Journal = "ready"
		readLogs := (*State).readJournal
		if logs != nil {
			readLogs = logs.collect
		}
		scan, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := readLogs(s, scan, c, now.Unix()); err != nil {
			r.Journal = "error"
		}
		cancel()
	} else if logs != nil {
		logs.close()
	}
	if c.Firewall {
		r.Firewall = "ready"
		if err := s.firewall(ctx, c, now.Unix(), restore); err != nil {
			r.Firewall = "error"
			for i := before; i < len(s.Pending); i++ {
				if s.Pending[i].Action == "limit" {
					delete(s.Bans, s.Pending[i].Source)
				}
				s.Pending[i].Action = "record"
				s.Pending[i].Until = 0
			}
		} else if !c.covers(s.Plan, now.Unix()) {
			r.Firewall = "partial"
		}
	} else if s.Fingerprint != "" {
		if err := nft(ctx, removeTable); err != nil {
			r.Firewall = "error"
		} else {
			s.Fingerprint = ""
		}
	}
	if (c.Mode == "observe" || c.Mode == "enforce") && s.Plan.Revision == 0 {
		r.XDP = "pending"
	} else if c.Mode == "observe" || c.Mode == "enforce" {
		r.XDP = "ready"
		if c.Mode == "observe" {
			r.XDP = "observe"
		}
		if err := applyXDP(c, s.Plan, &r, now.Unix(), pinPath, objectPath); err != nil {
			r.XDP = "error"
		} else {
			s.Attached = true
		}
	} else if s.Attached || func() bool { _, err := os.Lstat(pinPath); return err == nil }() {
		if detach(pinPath) != nil {
			r.XDP = "error"
		} else {
			s.Attached = false
		}
	}
	r.Events = s.Pending[:min(len(s.Pending), sec.MaxEvents)]
	r.Lost = s.Lost
	return r, nil
}

func (c Config) covers(plan sec.Plan, now int64) bool {
	for _, entry := range plan.Rules {
		if entry.Action != "deny" || entry.Expires <= now || slices.Contains(entry.Services, "host") {
			continue
		}
		prefix := netip.MustParsePrefix(entry.Source)
		for _, service := range entry.Services {
			if !slices.ContainsFunc(c.Listeners, func(l Listener) bool {
				return l.Service == service && l.Address.BitLen() == prefix.Addr().BitLen()
			}) {
				return false
			}
		}
	}
	return true
}

// Run is reached via a root-owned service or a local root action.
// The control process cannot select a path, executable, device or command.
func Run(ctx context.Context, action string) error {
	if os.Geteuid() != 0 || action == "apply" && !controllerPeer(int(os.Stdin.Fd())) {
		return sec.ErrInvalid
	}
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return err
	}
	var st unix.Stat_t
	if unix.Lstat(workDir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0077 != 0 {
		return sec.ErrInvalid
	}
	lock, err := os.Open(workDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if action == "serve" {
		return serveOpenRC(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	switch action {
	case "reset":
		return errors.Join(detach(pinPath), nft(ctx, removeTable))
	case "apply":
		_ = unix.SetsockoptTimeval(int(os.Stdin.Fd()), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
		return applyRequest(ctx, os.Stdin, os.Stdout, nil)
	case "restore":
		r, err := runOnce(ctx, Input{}, true, nil)
		if err != nil {
			return err
		}
		return restoreStatus(r)
	default:
		return sec.ErrInvalid
	}
}

func applyRequest(ctx context.Context, reader io.Reader, writer io.Writer, logs *logRelay) error {
	var in Input
	raw, err := io.ReadAll(io.LimitReader(reader, 131073))
	if err != nil || sec.Decode(raw, &in) != nil {
		return sec.ErrInvalid
	}
	r, err := runOnce(ctx, in, false, logs)
	if err != nil {
		return err
	}
	return json.NewEncoder(writer).Encode(r)
}

// The caller holds the host state lock. Read the pinned key and local
// authorizations again for every transaction, including offline refreshes.
func runOnce(ctx context.Context, in Input, restore bool, logs *logRelay) (sec.Report, error) {
	var c Config
	var s State
	raw, err := readTrustedFile(configPath, 256<<10)
	if err != nil || sec.Decode(raw, &c) != nil {
		return sec.Report{}, sec.ErrInvalid
	}
	// Both detection windows can be full at the same time, including IPv6
	// source and destination strings repeated for each distinct session.
	if raw, err = readTrustedFile(statePath, 16<<20); err == nil {
		if json.Unmarshal(raw, &s) != nil {
			return sec.Report{}, sec.ErrInvalid
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return sec.Report{}, err
	}
	r, err := s.reconcile(ctx, c, in, time.Now(), restore, logs)
	if err != nil {
		return sec.Report{}, err
	}
	return r, save(&s)
}

func restoreStatus(r sec.Report) error {
	if r.Journal == "error" || r.Firewall == "error" || r.XDP == "error" {
		return fmt.Errorf("host protection restore failed (journal=%s firewall=%s xdp=%s)", r.Journal, r.Firewall, r.XDP)
	}
	return nil
}
