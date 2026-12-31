package agent

import (
	"strings"
	"testing"

	pb "edge.local/platform/contracts/gen/control/v1"
)

func TestInventoryOnlyLocalListeners(t *testing.T) {
	inv := &pb.NetworkInventory{}
	scanSockets(inv, strings.NewReader("0: 0100007F:01BB 0100007F:0000 0A\n1: 0100007F:1234 0100007F:0000 01\n"), "tcp")
	scanSockets(inv, strings.NewReader("0: 00000000000000000000000001000000:0035 00000000:0000 07\n"), "udp")
	if len(inv.Sockets) != 2 || inv.Sockets[0].Address != "127.0.0.1" || inv.Sockets[0].Port != 443 || inv.Sockets[1].Address != "::1" || inv.Sockets[1].Transport != "udp" {
		t.Fatal(inv)
	}
	scanSockets(inv, strings.NewReader(strings.Repeat("0: 0100007F:1234 00000000:0000 0A\n", 600)), "tcp")
	if !inv.Incomplete || len(inv.Sockets) != 512 {
		t.Fatal("inventory limit")
	}
}
