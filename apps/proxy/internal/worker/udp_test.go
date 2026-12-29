package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
)

func TestSOCKSUDPReplyAddressFamilies(t *testing.T) {
	for _, value := range []string{"192.0.2.1:53", "[2001:db8::7]:443", "[::ffff:192.0.2.1]:53"} {
		addr := netip.MustParseAddrPort(value)
		got, data, err := parseSOCKSUDP(socksUDPReply(addr, []byte("response")))
		if err != nil || got != netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()).String() || string(data) != "response" {
			t.Fatalf("reply for %s: %s %q %v", value, got, data, err)
		}
	}
}

func TestSOCKSUDPAssociationRelaysWholeDatagramsAndCloses(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer listener.Close()
	ctrl, err := net.Dial("tcp4", listener.Addr().String())
	must(t, err)
	defer ctrl.Close()
	inbound, err := listener.Accept()
	must(t, err)
	defer inbound.Close()
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer backend.Close()
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(t, err)
	defer sender.Close()
	deadline := time.Now().Add(4 * time.Second)
	for _, socket := range []interface{ SetDeadline(time.Time) error }{ctrl, backend, sender} {
		must(t, socket.SetDeadline(deadline))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := &connection{client: inbound, ctx: ctx, cancel: cancel, account: &account{quota: limits.NewQuota(1 << 20)}, rate: limits.NewRateLimiter(80000)}
	w := &Worker{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.serveUDP(ctx, conn, func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "udp" || target != "[2001:db8::1]:53" {
				return nil, fmt.Errorf("unexpected endpoint")
			}
			return (&net.Dialer{}).DialContext(ctx, "udp4", backend.LocalAddr().String())
		}, "0.0.0.0:0")
	}()
	var reply [10]byte
	_, err = io.ReadFull(ctrl, reply[:])
	must(t, err)
	if !bytes.Equal(reply[:8], []byte{5, 0, 0, 1, 127, 0, 0, 1}) {
		t.Fatal("relay was not bound to the control listener")
	}
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
	payload := bytes.Repeat([]byte("z"), 2500)
	request := socksUDPReply(netip.MustParseAddrPort("[2001:db8::1]:53"), payload)
	_, err = sender.WriteToUDP(request, relay)
	must(t, err)
	buf := make([]byte, 4096)
	n, remote, err := backend.ReadFromUDP(buf)
	must(t, err)
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("rate limiter split packet into %d bytes", n)
	}
	for _, message := range []string{"first", "second"} {
		_, err = backend.WriteToUDP([]byte(message), remote)
		must(t, err)
		n, _, err = sender.ReadFromUDP(buf)
		must(t, err)
		host, response, err := parseSOCKSUDP(buf[:n])
		if err != nil || host != backend.LocalAddr().String() || string(response) != message {
			t.Fatalf("unexpected response %s %s %v", host, response, err)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("open association after lease expiry")
	}
}

func TestSOCKSUDPAssociationSupportsIPv6ControlConnections(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is unavailable: %v", err)
	}
	defer listener.Close()
	ctrl, err := net.Dial("tcp6", listener.Addr().String())
	must(t, err)
	defer ctrl.Close()
	inbound, err := listener.Accept()
	must(t, err)
	defer inbound.Close()

	backend, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
	must(t, err)
	defer backend.Close()
	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
	must(t, err)
	defer sender.Close()
	deadline := time.Now().Add(4 * time.Second)
	for _, socket := range []interface{ SetDeadline(time.Time) error }{ctrl, backend, sender} {
		must(t, socket.SetDeadline(deadline))
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn := &connection{client: inbound, ctx: ctx, cancel: cancel,
		account: &account{quota: limits.NewQuota(1 << 20)}, rate: limits.NewRateLimiter(80000)}
	w := &Worker{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.serveUDP(ctx, conn, func(ctx context.Context, network, target string) (net.Conn, error) {
			if network != "udp" || target != "[2001:db8::1]:53" {
				return nil, fmt.Errorf("unexpected endpoint")
			}
			return (&net.Dialer{}).DialContext(ctx, "udp6", backend.LocalAddr().String())
		}, "[::]:0")
	}()

	reply := make([]byte, 22)
	_, err = io.ReadFull(ctrl, reply)
	must(t, err)
	if reply[0] != 5 || reply[1] != 0 || reply[2] != 0 || reply[3] != 4 {
		t.Fatalf("relay was not bound to an IPv6 control listener: %v", reply[:4])
	}
	relayIP, ok := netip.AddrFromSlice(reply[4:20])
	if !ok || !relayIP.Is6() || !relayIP.IsLoopback() {
		t.Fatalf("unexpected IPv6 relay address: %v", relayIP)
	}
	relay := &net.UDPAddr{IP: net.IP(relayIP.AsSlice()), Port: int(binary.BigEndian.Uint16(reply[20:]))}
	payload := []byte("ipv6")
	request := socksUDPReply(netip.MustParseAddrPort("[2001:db8::1]:53"), payload)
	_, err = sender.WriteToUDP(request, relay)
	must(t, err)
	buf := make([]byte, 4096)
	n, remote, err := backend.ReadFromUDP(buf)
	must(t, err)
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("unexpected IPv6 UDP payload: %q", buf[:n])
	}
	_, err = backend.WriteToUDP([]byte("reply"), remote)
	must(t, err)
	n, _, err = sender.ReadFromUDP(buf)
	must(t, err)
	host, response, err := parseSOCKSUDP(buf[:n])
	if err != nil || host != backend.LocalAddr().String() || string(response) != "reply" {
		t.Fatalf("unexpected IPv6 UDP response %s %s %v", host, response, err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("IPv6 UDP association did not close")
	}
}
