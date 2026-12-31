package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	launchStateDir = "/var/lib/edge-node"
	launchBirdDir  = "/run/edge-bird"
	launchEnvDir   = "/etc/edge-node"

	bpfLDWABS = 0x20
	bpfJMPJEQ = 0x15
	bpfRETK   = 0x06

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	seccompSetMode  = 1
	seccompFlagSync = 1
)

var launchCaps = map[string][]string{
	"api":    nil,
	"node":   nil,
	"router": {"net_admin"},
	"access": {"net_admin"},
	"bird":   {"net_admin", "net_bind_service", "net_raw"},
	"proxy":  {"net_bind_service"},
	"cdn":    {"net_bind_service"},
}

var seccompArchSpecs = map[string]struct {
	auditArch uint32
	blocked   []uint32
}{
	"amd64": {0xc000003e, []uint32{101, 310, 311}},
	"arm64": {0xc00000b7, []uint32{117, 270, 271}},
}

func splitPOSIXArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inToken = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			escaped = true
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote or escape in options")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func parseEnvOptions(path, key string, optional bool) ([]string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if optional && errors.Is(err, unix.ENOENT) {
			return nil, nil
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o077 != 0 || st.Size > 65536 {
		return nil, fmt.Errorf("expected a protected root-owned file at %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return nil, fmt.Errorf("invalid options file size at %s", path)
	}
	return parseEnvAssignment(raw, key)
}

func parseEnvAssignment(raw []byte, key string) ([]string, error) {
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, trimmed)
	}
	if len(lines) != 1 {
		return nil, fmt.Errorf("expected one %s assignment", key)
	}
	k, v, ok := strings.Cut(lines[0], "=")
	if !ok || strings.TrimSpace(k) != key {
		return nil, fmt.Errorf("expected one %s assignment", key)
	}
	val := strings.TrimSpace(v)
	if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
		val = val[1 : len(val)-1]
	}
	return splitPOSIXArgs(val)
}

func buildLaunchArgs(role, dir, stateDir, birdDir, envDir string) ([]string, error) {
	if role == "access" {
		return []string{filepath.Join(dir, "edge-router"), "--state", filepath.Join(stateDir, "router"), "--host-only"}, nil
	}
	binary := filepath.Join(dir, "edge-"+role)
	if role == "api" {
		return []string{binary, "serve", "--config", "/etc/edge-api/server.json"}, nil
	}
	config := filepath.Join(stateDir, "bird", "edge.conf")
	sock := filepath.Join(birdDir, "bird.ctl")
	if role == "bird" {
		return []string{"/usr/sbin/bird", "-f", "-c", config, "-s", sock, "-P", filepath.Join(birdDir, "bird.pid")}, nil
	}
	envPath := filepath.Join(envDir, role+".env")
	if role == "node" {
		opts, err := parseEnvOptions(envPath, "EDGE_MODULES", true)
		if err != nil {
			return nil, err
		}
		return append([]string{binary, "run", "--state", stateDir}, opts...), nil
	}
	opts, err := parseEnvOptions(envPath, "EDGE_"+strings.ToUpper(role)+"_ARGS", role == "router")
	if err != nil {
		return nil, err
	}
	out := []string{binary, "--state", filepath.Join(stateDir, role)}
	if role == "router" {
		out = append(out, "--bird-config", config, "--bird-socket", sock)
	}
	return append(out, opts...), nil
}

func seccompFilter(goarch string) []unix.SockFilter {
	spec, ok := seccompArchSpecs[goarch]
	if !ok {
		return nil
	}
	n := len(spec.blocked)
	deny := uint8(4 + n)
	insns := make([]unix.SockFilter, 0, 5+n)
	insns = append(insns,
		unix.SockFilter{Code: bpfLDWABS, K: 4},
		unix.SockFilter{Code: bpfJMPJEQ, Jt: 0, Jf: deny - 2, K: spec.auditArch},
		unix.SockFilter{Code: bpfLDWABS, K: 0},
	)
	for i, nr := range spec.blocked {
		insns = append(insns, unix.SockFilter{Code: bpfJMPJEQ, Jt: deny - uint8(3+i+1), Jf: 0, K: nr})
	}
	insns = append(insns,
		unix.SockFilter{Code: bpfRETK, K: seccompRetAllow},
		unix.SockFilter{Code: bpfRETK, K: seccompRetErrno | uint32(unix.EPERM)},
	)
	return insns
}

func installSeccomp() error {
	insns := seccompFilter(runtime.GOARCH)
	if len(insns) == 0 {
		return nil
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			return nil
		}
		return err
	}
	prog := unix.SockFprog{
		Len:    uint16(len(insns)),
		Filter: &insns[0],
	}
	_, _, errno := unix.Syscall(unix.SYS_SECCOMP, seccompSetMode, seccompFlagSync, uintptr(unsafe.Pointer(&prog)))
	if errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EINVAL {
			return nil
		}
		return errno
	}
	return nil
}

func ensurePrivateDirFD(path string, uid, gid int) (int, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return -1, err
		}
		if err := os.Lchown(path, uid, gid); err != nil {
			return -1, err
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if int(st.Uid) != uid || st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("unsafe service directory at %s", path)
	}
	return fd, nil
}

func isolateMounts(role string, uid, gid int) error {
	const safe = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount("tmpfs", "/tmp", "tmpfs", safe, "mode=1777,size=64m"); err != nil {
		return err
	}
	if role == "api" || role == "node" {
		return nil
	}
	for _, extra := range []string{"/var/tmp", "/dev/shm"} {
		if info, err := os.Lstat(extra); err == nil && info.Mode().IsDir() {
			if err := unix.Mount("tmpfs", extra, "tmpfs", safe, "mode=1777,size=16m"); err != nil {
				return err
			}
		}
	}
	if info, err := os.Lstat("/var/lib/edge-security"); err == nil && info.Mode().IsDir() {
		if err := unix.Mount("tmpfs", "/var/lib/edge-security", "tmpfs", safe|unix.MS_RDONLY, "mode=000,size=1m"); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(launchStateDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("unexpected state symlink")
	}
	if role == "bird" || role == "router" {
		if info, err := os.Lstat(launchBirdDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("unexpected bird runtime symlink")
		}
		birdFD, err := ensurePrivateDirFD(launchBirdDir, uid, gid)
		if err != nil {
			return err
		}
		if err := unix.Mount("tmpfs", "/run", "tmpfs", safe, "mode=0755,size=1m"); err != nil {
			_ = unix.Close(birdFD)
			return err
		}
		if err := os.Mkdir(launchBirdDir, 0o700); err != nil {
			_ = unix.Close(birdFD)
			return err
		}
		if err := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", birdFD), launchBirdDir, "", unix.MS_BIND, ""); err != nil {
			_ = unix.Close(birdFD)
			return err
		}
		_ = unix.Close(birdFD)
		if err := unix.Mount("", launchBirdDir, "", safe|unix.MS_REMOUNT|unix.MS_BIND, ""); err != nil {
			return err
		}
		if err := unix.Mount("", "/run", "", unix.MS_REMOUNT|safe|unix.MS_RDONLY, ""); err != nil {
			return err
		}
	} else {
		if err := unix.Mount("tmpfs", "/run", "tmpfs", safe|unix.MS_RDONLY, "mode=000,size=1m"); err != nil {
			return err
		}
	}
	if err := unix.Mount("tmpfs", launchEnvDir, "tmpfs", safe|unix.MS_RDONLY, "mode=000,size=1m"); err != nil {
		return err
	}
	names := []string{role}
	if role == "access" {
		names = []string{"router"}
	}
	if role == "router" {
		names = []string{"router", "bird"}
	}
	sources := make(map[string]int, len(names))
	for _, name := range names {
		fd, err := ensurePrivateDirFD(filepath.Join(launchStateDir, name), uid, gid)
		if err != nil {
			for _, openFD := range sources {
				_ = unix.Close(openFD)
			}
			return err
		}
		sources[name] = fd
	}
	if err := unix.Mount("tmpfs", launchStateDir, "tmpfs", safe, "mode=0755"); err != nil {
		for _, openFD := range sources {
			_ = unix.Close(openFD)
		}
		return err
	}
	for _, name := range names {
		fd := sources[name]
		target := filepath.Join(launchStateDir, name)
		if err := os.Mkdir(target, 0o700); err != nil {
			_ = unix.Close(fd)
			return err
		}
		if err := unix.Mount(fmt.Sprintf("/proc/self/fd/%d", fd), target, "", unix.MS_BIND, ""); err != nil {
			_ = unix.Close(fd)
			return err
		}
		_ = unix.Close(fd)
		flags := uintptr(safe | unix.MS_REMOUNT | unix.MS_BIND)
		if role == "bird" {
			flags |= unix.MS_RDONLY
		}
		if err := unix.Mount("", target, "", flags, ""); err != nil {
			return err
		}
	}
	return unix.Mount("", launchStateDir, "", unix.MS_REMOUNT|safe|unix.MS_RDONLY, "")
}

func closeInheritedFDs() {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if err == nil && fd >= 3 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC)
		}
	}
}

func runLaunch(unit string) error {
	role := strings.TrimPrefix(unit, "edge-")
	caps, ok := launchCaps[role]
	if unit != "edge-"+role || !ok || os.Getuid() != 0 {
		return errors.New("expected a supported OpenRC service running as root")
	}
	account := "edge-node"
	if role == "api" {
		account = "edge-api"
	}
	u, err := user.Lookup(account)
	if err != nil {
		return err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 {
		return errors.New("expected an unprivileged service UID")
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil || gid <= 0 {
		return errors.New("expected an unprivileged service GID")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir := filepath.Dir(exe)
	_ = os.Chdir(dir)
	unix.Umask(0o077)
	var rlim unix.Rlimit
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &rlim)
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rlim); err == nil {
		limit := rlim.Max
		if limit > 65536 {
			limit = 65536
		}
		rlim.Cur = limit
		rlim.Max = limit
		_ = unix.Setrlimit(unix.RLIMIT_NOFILE, &rlim)
	}
	argv, err := buildLaunchArgs(role, dir, launchStateDir, launchBirdDir, launchEnvDir)
	if err != nil {
		return err
	}
	if err := isolateMounts(role, uid, gid); err != nil {
		return err
	}
	if role != "api" && role != "node" {
		if err := installSeccomp(); err != nil {
			return err
		}
	}
	capList := "-all"
	for _, c := range caps {
		capList += ",+" + c
	}
	setprivArgs := []string{
		"setpriv", "--no-new-privs", "--clear-groups",
		fmt.Sprintf("--reuid=%d", uid), fmt.Sprintf("--regid=%d", gid),
		"--bounding-set=" + capList, "--inh-caps=" + capList, "--ambient-caps=" + capList, "--",
	}
	setprivArgs = append(setprivArgs, argv...)
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/", "LANG=C.UTF-8"}
	closeInheritedFDs()
	return syscall.Exec("/bin/setpriv", setprivArgs, env)
}
