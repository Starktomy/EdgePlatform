//go:build linux

package routing

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsolatedBIRDRPKIReceivesROA(t *testing.T) {
	bird, err := exec.LookPath("bird")
	if err != nil {
		t.Skip("install BIRD 2 to exercise the RTR client")
	}
	client, err := exec.LookPath("birdc")
	if err != nil {
		t.Skip("install BIRD 2 tools to inspect the ROA table")
	}
	server := startTestRTRServer(t, []testROA{{prefix: [4]byte{203, 0, 113, 0}, prefixLen: 24, maxLen: 24, asn: 64512}})
	dir := t.TempDir()
	speaker := BIRDSpeaker{Binary: bird, Client: client, ConfigPath: filepath.Join(dir, "bird.conf"), Socket: filepath.Join(dir, "bird.ctl")}
	cfg := Config{RouterID: netip.MustParseAddr("192.0.2.1"), LocalASN: 64512, FibMode: "none", RPKI: []netip.AddrPort{server}}
	rendered, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(speaker.ConfigPath, rendered, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, bird, "-f", "-c", speaker.ConfigPath, "-s", speaker.Socket, "-P", filepath.Join(dir, "bird.pid"))
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(12 * time.Second)
	for {
		output, queryErr := exec.CommandContext(t.Context(), client, "-s", speaker.Socket, "show route table edge_roa4 all").CombinedOutput()
		if queryErr == nil && strings.Contains(string(output), "203.0.113.0/24") && strings.Contains(string(output), "64512") {
			return
		}
		if time.Now().After(deadline) {
			protocols, _ := exec.CommandContext(t.Context(), client, "-s", speaker.Socket, "show protocols all edge_rpki0").CombinedOutput()
			t.Fatalf("BIRD did not import the RTR ROA: %s\n%s", output, protocols)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type testROA struct {
	prefix            [4]byte
	prefixLen, maxLen uint8
	asn               uint32
}

func startTestRTRServer(t *testing.T, roas []testROA) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var served sync.WaitGroup
	served.Add(1)
	go func() {
		defer served.Done()
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			header := make([]byte, 8)
			if _, err := io.ReadFull(conn, header); err != nil {
				return
			}
			length := binary.BigEndian.Uint32(header[4:])
			if length < 8 || length > 64 {
				return
			}
			if length > 8 {
				if _, err := io.CopyN(io.Discard, conn, int64(length-8)); err != nil {
					return
				}
			}
			if header[0] > 2 || header[1] != 2 {
				continue
			}
			version := header[0]
			session := uint16(0x1234)
			responses := rtrPDU(version, 3, session, nil)
			for _, roa := range roas {
				payload := []byte{1, roa.prefixLen, roa.maxLen, 0, roa.prefix[0], roa.prefix[1], roa.prefix[2], roa.prefix[3]}
				payload = binary.BigEndian.AppendUint32(payload, roa.asn)
				responses = append(responses, rtrPDU(version, 4, 0, payload)...)
			}
			endPayload := []byte{0, 0, 0, 1}
			if version >= 1 {
				endPayload = append(endPayload, []byte{0, 0, 3, 0x84, 0, 0, 0, 90, 0, 2, 0xa3, 0}...)
			}
			responses = append(responses, rtrPDU(version, 7, session, endPayload)...)
			if _, err := conn.Write(responses); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); served.Wait() })
	server, err := netip.ParseAddrPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func rtrPDU(version, kind byte, session uint16, payload []byte) []byte {
	out := make([]byte, 8+len(payload))
	out[0], out[1] = version, kind
	binary.BigEndian.PutUint16(out[2:4], session)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(out)))
	copy(out[8:], payload)
	return out
}
