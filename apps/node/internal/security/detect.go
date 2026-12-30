// Package security runs the bounded security helper in the EdgeNode binary.
// Only root-owned configuration and verified control snapshots can authorize drops.
package security

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	sec "edge.local/platform/contracts/security"
)

type Signal struct {
	Kind, Source, Key, Session string
	At                         int64
}
type State struct {
	Plan        sec.Plan
	Cursor      string
	Signals     map[string][]Signal
	Suppressed  map[string]int64
	Bans        map[string]int64
	Pending     []sec.Event
	Lost        uint64
	Fingerprint string
	Attached    bool
}

type JournalLine struct {
	Unit       string `json:"_SYSTEMD_UNIT"`
	Executable string `json:"_EXE"`
	PID        string `json:"_PID"`
	Transport  string `json:"_TRANSPORT"`
	Cursor     string `json:"__CURSOR"`
	Stamp      string `json:"__REALTIME_TIMESTAMP"`
	Message    string `json:"MESSAGE"`
}

func (l *JournalLine) UnmarshalJSON(data []byte) error {
	type rawLine struct {
		Unit       string          `json:"_SYSTEMD_UNIT"`
		Executable string          `json:"_EXE"`
		PID        string          `json:"_PID"`
		Transport  string          `json:"_TRANSPORT"`
		Cursor     string          `json:"__CURSOR"`
		Stamp      string          `json:"__REALTIME_TIMESTAMP"`
		Message    json.RawMessage `json:"MESSAGE"`
	}
	var raw rawLine
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	l.Unit = raw.Unit
	l.Executable = raw.Executable
	l.PID = raw.PID
	l.Transport = raw.Transport
	l.Cursor = raw.Cursor
	l.Stamp = raw.Stamp
	l.Message = ""
	if len(raw.Message) > 0 {
		var s string
		if json.Unmarshal(raw.Message, &s) == nil {
			l.Message = s
		} else {
			var b []byte
			if err := json.Unmarshal(raw.Message, &b); err != nil {
				return err
			}
			l.Message = string(b)
		}
	}
	return nil
}

var failed = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?.+ from ([0-9a-fA-F:.]+) port ([0-9]{1,5}) ssh2(?:: .*)?$`)
var portProbe = regexp.MustCompile(`^EDGE_PROBE .* SRC=([0-9a-fA-F:.]+) DST=([0-9a-fA-F:.]+) .* PROTO=(TCP|UDP) .*DPT=([0-9]{1,5})(?: |$)`)

func parse(l JournalLine) (Signal, bool) {
	micro, err := strconv.ParseInt(l.Stamp, 10, 64)
	if err != nil {
		return Signal{}, false
	}
	ssh := (l.Unit == "ssh.service" || l.Unit == "sshd.service" || strings.HasPrefix(l.Unit, "sshd@")) &&
		slices.Contains([]string{"/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session", "/usr/lib/ssh/sshd-session", "/usr/libexec/sshd-session"}, l.Executable)
	if !ssh && l.Transport != "kernel" {
		return Signal{}, false
	}
	return parseMessage(micro/1000000, ssh, l.PID, l.Message)
}

// Only call after verifying the sender using the local logging backend.
func parseMessage(at int64, ssh bool, pid, message string) (Signal, bool) {
	s := Signal{At: at}
	var addr string
	if ssh {
		m := failed.FindStringSubmatch(message)
		if m == nil {
			return s, false
		}
		if n, err := strconv.ParseUint(pid, 10, 32); err != nil || n == 0 || strconv.FormatUint(n, 10) != pid {
			return s, false
		}
		addr = m[1]
		s.Session = pid
		s.Kind = "ssh_failure"
	} else {
		m := portProbe.FindStringSubmatch(message)
		if m == nil {
			return s, false
		}
		dst, err := netip.ParseAddr(m[2])
		if err != nil || !sec.ValidIP(dst) {
			return s, false
		}
		addr = m[1]
		s.Key = dst.String() + "/" + m[3]
		s.Session = m[4]
		s.Kind = "port_probe"
	}
	ip, err := netip.ParseAddr(addr)
	if err != nil || !sec.ValidIP(ip.Unmap()) {
		return s, false
	}
	s.Source = ip.Unmap().String()
	s.Key = s.Kind + "/" + s.Source + "/" + s.Key
	return s, true
}

func (s *State) expire(now int64, ack []string) {
	s.Pending = slices.DeleteFunc(s.Pending, func(e sec.Event) bool {
		if slices.Contains(ack, e.ID) {
			return true
		}
		if e.Time < now-259000 {
			s.Lost++
			return true
		}
		return false
	})
	for key, signals := range s.Signals {
		maxAge := int64(60)
		if strings.HasPrefix(key, "port_probe/") {
			maxAge = 30
		}
		v := slices.DeleteFunc(signals, func(sig Signal) bool { return sig.At < now-maxAge })
		if len(v) == 0 {
			delete(s.Signals, key)
		} else {
			s.Signals[key] = v
		}
	}
	for _, m := range []map[string]int64{s.Bans, s.Suppressed} {
		for key, end := range m {
			if end <= now {
				delete(m, key)
			}
		}
	}
}
func (s *State) observe(sig Signal, c Config, now int64) {
	window, threshold := int64(60), 8
	if sig.Kind == "port_probe" {
		window, threshold = 30, 12
	}
	if sig.At < now-window || sig.At > now+2 || s.Suppressed[sig.Key] > now {
		return
	}
	if s.Signals == nil {
		s.Signals = make(map[string][]Signal)
	}
	if s.Suppressed == nil {
		s.Suppressed = make(map[string]int64)
	}
	if s.Bans == nil {
		s.Bans = make(map[string]int64)
	}
	kindCount := 0
	prefix := sig.Kind + "/"
	for k := range s.Signals {
		if strings.HasPrefix(k, prefix) {
			kindCount++
		}
	}
	for k := range s.Suppressed {
		if strings.HasPrefix(k, prefix) {
			kindCount++
		}
	}
	if kindCount >= 2048 && s.Signals[sig.Key] == nil {
		s.Lost++
		return
	}
	signals := slices.DeleteFunc(s.Signals[sig.Key], func(v Signal) bool { return v.At < now-window })
	for _, v := range signals {
		if v.Session == sig.Session {
			return
		}
	}
	signals = append(signals, sig)
	if len(signals) < threshold {
		s.Signals[sig.Key] = signals
		return
	}
	delete(s.Signals, sig.Key)
	s.Suppressed[sig.Key] = now + window
	var id [16]byte
	rand.Read(id[:])
	event := sec.Event{ID: hex.EncodeToString(id[:]), Kind: sig.Kind, Source: sig.Source, Count: threshold, Time: now, Action: "record"}
	ip := netip.MustParseAddr(sig.Source)
	if sig.Kind == "ssh_failure" && c.AutomaticSSH && c.Firewall && !c.rescue(ip) && s.Plan.Decision("ssh", ip, now) == "" && s.Bans[sig.Source] <= now && len(s.Bans) < 256 {
		s.Bans[sig.Source] = now + 600
		event.Action = "limit"
		event.Until = now + 600
	}
	if len(s.Pending) < 1024 {
		s.Pending = append(s.Pending, event)
	} else {
		s.Lost++
	}
}

func (s *State) readJournal(ctx context.Context, c Config, now int64) error {
	args := []string{"--no-pager", "--quiet", "-o", "json", "--output-fields=MESSAGE,_PID,_EXE,_TRANSPORT,_SYSTEMD_UNIT"}
	if s.Cursor != "" {
		args = append(args, "--after-cursor="+s.Cursor)
	} else {
		args = append(args, "--since=-60seconds")
	}
	args = append(args, "_COMM=sshd", "_COMM=sshd-session", "+", "_TRANSPORT=kernel")
	cmd := exec.CommandContext(ctx, "/usr/bin/journalctl", args...)
	r, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	bounded, err := s.consume(r, c, now)
	if bounded || err != nil {
		_ = cmd.Process.Kill()
	}
	ended := cmd.Wait()
	if err != nil {
		return err
	}
	if !bounded && ended != nil {
		s.Cursor = ""
		s.Lost++
		return ended
	}
	return nil
}
func (s *State) consume(r io.Reader, c Config, now int64) (bool, error) {
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 0; scan.Scan(); n++ {
		var l JournalLine
		if json.Unmarshal(scan.Bytes(), &l) != nil || len(l.Cursor) > 512 || l.Cursor == "" {
			s.Lost++
			continue
		}
		s.Cursor = l.Cursor
		if sig, ok := parse(l); ok {
			s.observe(sig, c, now)
		}
		if n >= 2047 {
			s.Lost++
			return true, nil
		}
	}
	if err := scan.Err(); err != nil {
		s.Lost++
		s.Cursor = ""
		return false, err
	}
	return false, nil
}
