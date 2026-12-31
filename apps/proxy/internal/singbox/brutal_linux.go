//go:build linux

package singbox

import (
	"os"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

func brutalAvailable() bool {
	// Precheck /proc before setsockopt so running as root never triggers
	// kernel module autoloading.
	available, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
	if err != nil || !slices.Contains(strings.Fields(string(available)), "brutal") {
		return false
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "brutal") == nil
}
