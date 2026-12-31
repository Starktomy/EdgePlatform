//go:build linux && badlinkname

package singbox

import (
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/ktls"
	"golang.org/x/sys/unix"
)

const KernelTLSBuilt = true

func kernelTLSAvailable(rx bool) bool {
	// The upstream probe may invoke modprobe when run as root. Require
	// host provisioning before checking support for the requested direction.
	if _, err := os.Stat("/sys/module/tls"); err != nil {
		return false
	}
	ulps, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_ulp")
	if err != nil || !slices.Contains(strings.Fields(string(ulps)), "tls") {
		return false
	}
	support, err := ktls.KernelSupport()
	if err != nil || !support.TLS || !support.TLS_Version13 || (rx && !support.TLS_Version13_RX) {
		return false
	}
	return probeKernelTLSSocket()
}

func probeKernelTLSSocket() bool {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if server := <-accepted; server != nil {
		defer server.Close()
	}
	if err != nil {
		return false
	}
	defer client.Close()
	tcp, ok := client.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptString(int(fd), unix.SOL_TCP, unix.TCP_ULP, "tls")
	}); err != nil {
		return false
	}
	return sockErr == nil
}
