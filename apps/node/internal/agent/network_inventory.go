package agent

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	pb "edge.local/platform/contracts/gen/control/v1"
)

// Only local bindings. Connected peers, process IDs and command lines never
// enter the inventory, even on machines hosting thousands of client sessions.
func networkInventory() *pb.NetworkInventory {
	out := &pb.NetworkInventory{}
	links, err := net.Interfaces()
	if err != nil {
		out.Incomplete = true
	}
	for _, link := range links {
		if len(out.Interfaces) >= 64 {
			out.Incomplete = true
			break
		}
		if link.Name == "" || len(link.Name) > 64 || !utf8.ValidString(link.Name) || strings.IndexFunc(link.Name, unicode.IsControl) >= 0 || strings.ContainsAny(link.Name, "/\\") || link.Name == "." || link.Name == ".." || link.MTU < 0 || link.MTU > 1<<24 {
			out.Incomplete = true
			continue
		}
		item := &pb.NetworkInterface{Name: link.Name, Mtu: uint32(link.MTU), Up: link.Flags&net.FlagUp != 0}
		ips, e := link.Addrs()
		if e != nil {
			out.Incomplete = true
		}
		for _, ip := range ips {
			if len(item.Addresses) >= 64 {
				out.Incomplete = true
				break
			}
			prefix, e := netip.ParsePrefix(ip.String())
			if e == nil && !prefix.Addr().Is4In6() {
				item.Addresses = append(item.Addresses, prefix.String())
			} else {
				out.Incomplete = true
			}
		}
		if runtime.GOOS == "linux" {
			counter := func(name string) uint64 {
				data, err := os.ReadFile("/sys/class/net/" + link.Name + "/statistics/" + name + "_bytes")
				if err != nil {
					return 0
				}
				v, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
				return v
			}
			item.RxBytes, item.TxBytes = counter("rx"), counter("tx")
		}
		out.Interfaces = append(out.Interfaces, item)
	}
	if runtime.GOOS != "linux" {
		out.Incomplete = true
		return out
	}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + name)
		if err != nil {
			out.Incomplete = true
			continue
		}
		scanSockets(out, f, name[:3])
		f.Close()
	}
	return out
}

func scanSockets(out *pb.NetworkInventory, r io.Reader, transport string) {
	limit := &io.LimitedReader{R: r, N: 2 << 20}
	scan := bufio.NewScanner(limit)
	for scan.Scan() {
		parts := strings.Fields(scan.Text())
		if len(parts) < 4 || transport == "tcp" && parts[3] != "0A" || transport == "udp" && parts[3] != "07" {
			continue
		}
		host, p, ok := strings.Cut(parts[1], ":")
		data, err := hex.DecodeString(host)
		if !ok || err != nil || len(data) != 4 && len(data) != 16 {
			continue
		}
		for i := 0; i < len(data); i += 4 {
			binary.NativeEndian.PutUint32(data[i:], binary.BigEndian.Uint32(data[i:]))
		}
		ip, _ := netip.AddrFromSlice(data)
		port, e := strconv.ParseUint(p, 16, 16)
		if e != nil || port == 0 {
			continue
		}
		if len(out.Sockets) >= 512 {
			out.Incomplete = true
			break
		}
		out.Sockets = append(out.Sockets, &pb.ListeningSocket{Address: ip.Unmap().String(), Port: uint32(port), Transport: transport})
	}
	if limit.N == 0 || scan.Err() != nil {
		out.Incomplete = true
	}
}
