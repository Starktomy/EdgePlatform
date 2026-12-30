package security

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	sec "edge.local/platform/contracts/security"
	"golang.org/x/sys/unix"
)

// Workers run as the same account. Require the exact child recorded by
// supervise-daemon and check that the socket's original peer is still alive
// after reading OpenRC's record, even if the numeric PID has been recycled.
var peerPidfdUnsupported sync.Once

func openRCPeer(fd int, uid uint32) bool {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || cred.Pid <= 1 || uid == 0 || cred.Uid != uid {
		return false
	}
	pidfd, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
	if err != nil {
		if errors.Is(err, unix.ENOPROTOOPT) {
			peerPidfdUnsupported.Do(func() {
				log.Printf("openrc peer check unavailable: kernel lacks SO_PEERPIDFD")
			})
		}
		return false
	}
	defer unix.Close(pidfd)
	pid := strconv.Itoa(int(cred.Pid))
	record, err := readTrustedFile("/run/openrc/options/edge-node/child_pid", 32)
	if err != nil || strings.TrimSpace(string(record)) != pid {
		return false
	}
	// A stale child_pid alone must not authorize another process after a crash.
	supervisor, err := readTrustedFile("/run/supervise-edge-node.pid", 32)
	if err != nil {
		return false
	}
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil || !strings.Contains(string(status), "\nPPid:\t"+strings.TrimSpace(string(supervisor))+"\n") {
		return false
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}, 0)
	return err == nil && n == 0
}

func authorized(conn *net.UnixConn, uid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var ok bool
	err = raw.Control(func(fd uintptr) { ok = openRCPeer(int(fd), uid) })
	return err == nil && ok
}

// A crashed supervisor can leave a socket behind. Only the lock holder may
// replace it. Both sockets live directly in the root-controlled /run.
func clearSocket(path string) error {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return sec.ErrInvalid
	}
	return os.Remove(path)
}

func serveOpenRC(ctx context.Context) error {
	account, err := user.Lookup("edge-node")
	if err != nil {
		return err
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid == 0 || os.Getegid() == 0 || account.Gid != strconv.Itoa(os.Getegid()) ||
		!trusted("/etc/alpine-release") || !trusted("/run/openrc/softlevel") {
		return sec.ErrInvalid
	}
	if err := clearSocket(Socket); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: Socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(Socket, 0660); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var logs logRelay
	defer logs.close()

	// Restore on boot and keep kernel leases and detection windows current
	// while the controller is stopped. Rejected connections never defer work.
	var next time.Time
	boot := true
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			call, cancel := context.WithTimeout(ctx, 7*time.Second)
			r, err := runOnce(call, Input{}, boot, &logs)
			cancel()
			if err == nil {
				if r.Firewall != "error" {
					boot = false
				}
				err = restoreStatus(r)
			}
			if err != nil {
				log.Printf("security refresh: %v", err)
			}
			next = time.Now().Add(10 * time.Second)
		}
		if err := listener.SetDeadline(next); err != nil {
			return err
		}
		conn, err := listener.AcceptUnix()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if !authorized(conn, uint32(uid)) {
			conn.Close()
			continue
		}
		call, cancel := context.WithTimeout(ctx, 7*time.Second)
		deadline, _ := call.Deadline()
		err = conn.SetDeadline(deadline)
		if err == nil {
			err = applyRequest(call, conn, conn, &logs)
		}
		conn.Close()
		cancel()
		if err != nil {
			log.Printf("security request: %v", err)
			continue
		}
		next = time.Now().Add(10 * time.Second)
	}
	return ctx.Err()
}
