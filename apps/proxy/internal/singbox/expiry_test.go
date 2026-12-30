package singbox

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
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
