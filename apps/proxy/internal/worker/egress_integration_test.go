package worker

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	M "github.com/sagernet/sing/common/metadata"
)

// This fixture uses only a veth pair, with an isolated echo server returning
// the source it really observed for each TCP connection and UDP datagram.
func TestIsolatedDualStackProxySources(t *testing.T) {
	if os.Getenv("EDGE_PROXY_EGRESS_NETNS") != "1" {
		t.Skip("use make proxy-egress-integration")
	}
	if _, err := net.InterfaceByName("edge-source"); err != nil {
		t.Fatal("missing isolated test interface")
	}
	const source4, source6 = "93.184.216.3", "2606:2800:220:1::3"
	open := func(f *fixture, plan *artifact.ProxyPlan) {
		t.Helper()
		writeWorkerSettings(t, f.dir, settingsDocument{Version: settingsVersion, AllowedSources: []string{source4, source6}})
		plan.EgressPolicyRef = id()
		plan.Egress = &artifact.ProxyEgress{Ipv4: netip.MustParseAddr(source4).AsSlice(), Ipv6: netip.MustParseAddr(source6).AsSlice()}
		w, err := OpenPublic(f.dir)
		must(t, err)
		t.Cleanup(w.Close)
		result, err := w.Execute(t.Context(), f.request(plan))
		must(t, err)
		if result.State != control.ResultState_VERIFIED {
			t.Fatal(result.ErrorCode)
		}
	}
	forward := newFixture(t, "")
	open(forward, forward.plan(1, 1, hash(t, "pass")))
	sub := newFixture(t, "")
	port := sbFreePort(t)
	const uuid = "11111111-1111-4111-8111-111111111111"
	open(sub, sbPlan(sub, 1, 1, port, uuid))
	client, closeClient := sbClient(t, sbFreePort(t), port, uuid)
	defer closeClient()
	ctrl := dial(t, forward.socks)
	exchange(t, ctrl, []byte{5, 1, 2}, []byte{5, 2})
	exchange(t, ctrl, []byte{1, 4, 't', 'e', 's', 't', 4, 'p', 'a', 's', 's'}, []byte{1, 0})
	_, err := ctrl.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	must(t, err)
	var reply [10]byte
	_, err = io.ReadFull(ctrl, reply[:])
	must(t, err)
	relay := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}
	sock, err := net.DialUDP("udp4", nil, relay)
	must(t, err)
	defer sock.Close()
	for _, test := range []struct{ target, source string }{{"93.184.216.2:19021", source4}, {"[2606:2800:220:1::2]:19021", source6}} {
		t.Run(test.target, func(t *testing.T) {
			target := netip.MustParseAddrPort(test.target)
			deadline := time.Now().Add(5 * time.Second)
			tunnel := forward.requestHTTP("CONNECT", test.target, "pass", 200)
			defer tunnel.Close()
			exchange(t, tunnel, []byte("hello"), []byte(test.source))
			buf := make([]byte, 256)
			must(t, sock.SetDeadline(deadline))
			_, err := sock.Write(socksUDPReply(target, []byte("test")))
			must(t, err)
			n, err := sock.Read(buf)
			must(t, err)
			peer, payload, err := parseSOCKSUDP(buf[:n])
			if err != nil || peer != test.target || string(payload) != test.source+"/test" {
				t.Fatalf("SOCKS UDP %q %q %v", peer, payload, err)
			}
			for _, network := range []string{"tcp", "udp"} {
				t.Run("VLESS-"+network, func(t *testing.T) {
					conn, err := client.Outbound().Default().DialContext(t.Context(), network, M.SocksaddrFromNetIP(target))
					must(t, err)
					defer conn.Close()
					must(t, conn.SetDeadline(deadline))
					want := test.source
					if network == "udp" {
						want += "/hello"
					}
					exchange(t, conn, []byte("hello"), []byte(want))
				})
			}
		})
	}
}
