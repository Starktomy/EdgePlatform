package singbox

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestMieruBindsLoopbackOnly(t *testing.T) {
	for _, transport := range []string{"tcp", "udp"} {
		t.Run(transport, func(t *testing.T) {
			var port uint16
			if transport == "tcp" {
				port = quicFreeTCPPort(t)
			} else {
				port = quicFreeUDPPort(t)
			}
			now := time.Now()
			target := netip.MustParseAddrPort("127.0.0.1:18082")
			cfg := &Config{
				Until: now.Add(time.Hour),
				Inbounds: []Inbound{{
					EndpointID: bytes16(0x41),
					Tag:        "singbox-mieru-loopback",
					RealmID:    bytes16(9),
					Port:       port,
					Protocol:   "mieru",
					Transport:  transport,
					Security:   "native",
					Options:    InboundOptions{MieruTransport: map[string]string{"tcp": "TCP", "udp": "UDP"}[transport]},
				}},
				Users: []User{{
					Key:        "u-mieru",
					Protocol:   "mieru",
					Material:   []byte("alice\n" + string(quicMaterial("hysteria2"))),
					Grant:      bytes16(0x10),
					PolicyID:   bytes16(0x20),
					Principal:  bytes16(0x30),
					Credential: bytes16(0x40),
					Endpoints:  map[string]struct{}{"41414141414141414141414141414141": {}},
					From:       now.Add(-time.Minute),
					Until:      now.Add(time.Hour),
				}},
			}
			rt, err := New(cfg, target, now)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.Close()

			if transport == "tcp" {
				if l, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
					_ = l.Close()
					t.Fatal("127.0.0.1 port was not bound by mieru")
				}
				alt, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", port))
				if err != nil {
					t.Fatalf("mieru bound wildcard instead of 127.0.0.1: %v", err)
				}
				_ = alt.Close()
			} else {
				if l, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
					_ = l.Close()
					t.Fatal("127.0.0.1 UDP port was not bound by mieru")
				}
				alt, err := net.ListenPacket("udp4", fmt.Sprintf("127.0.0.2:%d", port))
				if err != nil {
					t.Fatalf("mieru bound UDP wildcard instead of 127.0.0.1: %v", err)
				}
				_ = alt.Close()
			}
		})
	}
}

func TestMieruRejectsNonLoopbackListen(t *testing.T) {
	for _, raw := range []string{"", "0.0.0.0", "127.0.0.2"} {
		var addr *badoption.Addr
		if raw != "" {
			parsed := badoption.Addr(netip.MustParseAddr(raw))
			addr = &parsed
		}
		_, err := buildLoopbackMieruServerConfig(option.MieruInboundOptions{
			ListenOptions: option.ListenOptions{Listen: addr, ListenPort: 18445},
			Transport:     "TCP",
			Users:         []option.MieruUser{{Name: "alice", Password: "secret"}},
		})
		if err == nil {
			t.Errorf("accepted non-loopback listen address %q", raw)
		}
	}
}
