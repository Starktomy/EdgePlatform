package singbox

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func TestTrojanClientTransitionsOnOneListener(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	target, stop := startEcho(t)
	defer stop()
	port := freePort(t)
	cfg := tcpServerConfig(t, "trojan", port, cert, key)
	cfg.Users = append(cfg.Users, userFor("trojan", cfg.Users[0], 5, 6, 1, alternativeMaterial("trojan")))
	cfg.Users = append(cfg.Users, userFor("trojan", cfg.Users[0], 7, 8, 1, rotatedMaterial("trojan")))
	cfg.Users[0].Until = time.Now().Add(time.Minute)
	cfg.Users[2].From = cfg.Users[0].Until
	r, err := New(cfg, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), target), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var clients []uint16
	for _, user := range cfg.Users {
		client := freePort(t)
		startProtocolClient(t, client, tcpClientOutbound(t, "trojan", port, cert, user.Material), outboundRegistrar("trojan"))
		clients = append(clients, client)
	}
	connect := func(index int, allowed bool) net.Conn {
		t.Helper()
		c, err := socksDial(clients[index], target)
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			err = echoRoundTrip(c, "trojan")
		}
		if (err == nil) != allowed {
			t.Fatalf("user %d forwarding, allowed=%v, error=%v", index, allowed, err)
		}
		return c
	}
	expiring := connect(0, true)
	surviving := connect(1, true)
	connect(2, false)
	r.mu.Lock()
	r.refreshLocked(cfg.Users[2].From)
	r.mu.Unlock()
	if err := echoRoundTrip(expiring, "expired"); err == nil {
		t.Fatal("expired session continued to forward")
	}
	if err := echoRoundTrip(surviving, "unaffected"); err != nil {
		t.Fatalf("unrelated session interrupted: %v", err)
	}
	connect(0, false)
	connect(2, true)
}

func TestImmutableInboundUserTransitions(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	for _, proto := range []string{"trojan", "naive"} {
		t.Run(proto, func(t *testing.T) {
			cfg := tcpServerConfig(t, proto, freePort(t), cert, key)
			cfg.Users = append(cfg.Users, userFor(proto, cfg.Users[0], 5, 6, 1, alternativeMaterial(proto)))
			cfg.Users = append(cfg.Users, userFor(proto, cfg.Users[0], 7, 8, 1, rotatedMaterial(proto)))
			cfg.Users[0].Until = time.Now().Add(30 * time.Second)
			cfg.Users[2].From = cfg.Users[0].Until
			r, err := New(cfg, netip.MustParseAddrPort("127.0.0.1:9119"), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			handler, _ := ProtocolHandlerFor(proto)
			connect := func(u User) net.Conn {
				raw, peer := net.Pipe()
				t.Cleanup(func() { _ = peer.Close() })
				t.Cleanup(func() { _ = raw.Close() })
				return r.tracker.RoutedConnection(t.Context(), raw, adapter.InboundContext{
					Inbound: cfg.Inbounds[0].Tag, User: protocolLogin(handler, cfg.Inbounds[0], u),
				}, nil, nil)
			}
			first := connect(cfg.Users[0])
			other := connect(cfg.Users[1])
			defer first.Close()
			defer other.Close()
			if _, denied := connect(cfg.Users[2]).(rejectedConn); !denied {
				t.Fatal("future user was admitted early")
			}
			if r.ActiveConnections() != 2 {
				t.Fatal("expected two live connections")
			}
			when := cfg.Users[0].Until.Add(time.Second)
			if !r.Active(time.Now()) {
				t.Fatal("not initially active")
			}
			r.mu.Lock()
			r.refreshLocked(when)
			r.mu.Unlock()
			if r.ActiveConnections() != 1 || r.Stats(cfg.Users[1].Key).Active != 1 {
				t.Fatal("unrelated connection terminated")
			}
			if _, denied := connect(cfg.Users[0]).(rejectedConn); !denied {
				t.Fatal("expired user was admitted")
			}
			activated := connect(cfg.Users[2])
			defer activated.Close()
			if r.Stats(cfg.Users[2].Key).Active != 1 {
				t.Fatal("newly valid user was denied")
			}
			if !r.Active(when) {
				t.Errorf("runtime stopped despite %d valid user(s) for this protocol", len(cfg.ActiveUsers(when)))
			}
		})
	}
}

func TestLoopbackRejectedUserNeverDialsOrigin(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()

	cert, key, _ := makeCert(t, t.TempDir())
	cfg := tcpServerConfig(t, "trojan", freePort(t), cert, key)
	cfg.PublicEgress = false
	cfg.Users[0].Until = time.Now().Add(time.Minute)
	target := ln.Addr().(*net.TCPAddr).AddrPort()
	r, err := New(cfg, target, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Expire user 0 after startup, then route a connection through the loopback outbound.
	r.mu.Lock()
	r.refreshLocked(cfg.Users[0].Until.Add(time.Second))
	r.mu.Unlock()

	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	out, ok := r.box.Outbound().Outbound("direct")
	if !ok {
		t.Fatal("missing direct outbound")
	}
	handler, ok := out.(adapter.ConnectionHandler)
	if !ok {
		t.Fatal("direct outbound does not implement ConnectionHandler")
	}
	routed := r.tracker.RoutedConnection(t.Context(), raw, adapter.InboundContext{
		Inbound: cfg.Inbounds[0].Tag, User: cfg.Users[0].Key,
	}, nil, nil)
	closed := make(chan struct{})
	handler.NewConnection(t.Context(), routed, adapter.InboundContext{
		Destination: M.SocksaddrFromNet(ln.Addr()),
	}, func(error) { close(closed) })
	<-closed
	select {
	case <-accepted:
		t.Fatal("rejected user dialed loopback origin")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestNewEnforcesBoundaryCrossedDuringStartup(t *testing.T) {
	cert, key, _ := makeCert(t, t.TempDir())
	cfg := tcpServerConfig(t, "trojan", freePort(t), cert, key)
	start := time.Now().Add(-time.Second)
	cfg.Until = start.Add(50 * time.Millisecond)
	cfg.Users[0].Until = cfg.Until
	r, err := New(cfg, netip.MustParseAddrPort("127.0.0.1:9119"), start)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Active(time.Now()) {
		t.Fatal("runtime remained active after cfg.Until elapsed before/during startup")
	}
}
