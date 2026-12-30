package worker

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
)

const (
	maxUDPFlows = 32
	udpFlowIdle = 30 * time.Second
)

type udpDialer func(context.Context, string, string) (net.Conn, error)

// The TCP control connection owns the relay. Bind it only to that listener's
// address, and pin the authenticated peer's UDP port after the first packet.
func (w *Worker) serveUDP(ctx context.Context, c *connection, dial udpDialer, requested string) {
	peer, ok := c.client.RemoteAddr().(*net.TCPAddr)
	if !ok || peer.IP == nil {
		return
	}
	local, ok := c.client.LocalAddr().(*net.TCPAddr)
	if !ok || local.IP == nil {
		return
	}
	_, port, err := net.SplitHostPort(requested)
	if err != nil {
		return
	}
	sourcePort, err := strconv.Atoi(port)
	if err != nil {
		return
	}
	network := "udp4"
	bindIP := local.IP.To4()
	if bindIP == nil {
		network = "udp6"
		bindIP = local.IP
	}
	relay, err := net.ListenUDP(network, &net.UDPAddr{IP: bindIP})
	if err != nil {
		return
	}
	defer relay.Close()
	if !writeSOCKSBind(c.client, relay.LocalAddr().(*net.UDPAddr)) {
		return
	}
	_ = c.client.SetDeadline(time.Time{})
	w.mu.Lock()
	quota := c.account.quota
	w.mu.Unlock()
	go func() { _, _ = io.Copy(io.Discard, c.client); c.cancel() }()
	stopRelay := context.AfterFunc(ctx, func() { _ = relay.Close() })
	defer stopRelay()

	var mu sync.Mutex
	flows := make(map[string]net.Conn)
	var packets sync.WaitGroup
	defer func() {
		c.cancel()
		mu.Lock()
		for _, remote := range flows {
			_ = remote.Close()
		}
		mu.Unlock()
		packets.Wait()
	}()
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		_ = relay.SetReadDeadline(time.Now().Add(forwardIdleTimeout))
		n, source, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !source.IP.Equal(peer.IP) || sourcePort != 0 && source.Port != sourcePort {
			continue
		}
		host, payload, err := parseSOCKSUDP(buf[:n])
		if err != nil {
			continue
		}
		sourcePort = source.Port
		mu.Lock()
		remote, full := flows[host], len(flows) >= maxUDPFlows
		mu.Unlock()
		if remote == nil {
			if full {
				continue
			}
			remote, err = dial(ctx, "udp", host)
			if err != nil {
				continue
			}
			addr, ok := remote.RemoteAddr().(*net.UDPAddr)
			if !ok {
				_ = remote.Close()
				continue
			}
			mu.Lock()
			flows[host] = remote
			mu.Unlock()
			packets.Go(func() {
				defer func() {
					_ = remote.Close()
					mu.Lock()
					delete(flows, host)
					mu.Unlock()
				}()
				reply := make([]byte, 64<<10)
				for ctx.Err() == nil {
					_ = remote.SetReadDeadline(time.Now().Add(udpFlowIdle))
					n, err := remote.Read(reply)
					if err != nil {
						return
					}
					packet := socksUDPReply(addr.AddrPort(), reply[:n])
					if !writeUDPToClient(relay, source, packet, c, quota) {
						c.cancel()
						return
					}
				}
			})
		}
		_ = remote.SetReadDeadline(time.Now().Add(udpFlowIdle))
		stopWrite := context.AfterFunc(ctx, func() { _ = remote.Close() })
		err = writeUDPDatagram(c, quota, remote, payload)
		stopWrite()
		if err != nil {
			_ = remote.Close()
			if err == errQuotaExceeded {
				return
			}
		}
	}
}

func socksUDPReply(from netip.AddrPort, data []byte) []byte {
	address := from.Addr().Unmap()
	header := make([]byte, 4, 4+address.BitLen()/8+2+len(data))
	header[3] = 1
	if address.Is6() {
		header[3] = 4
	}
	header = append(header, address.AsSlice()...)
	header = binary.BigEndian.AppendUint16(header, from.Port())
	return append(header, data...)
}

// Wait for the whole datagram before the single UDP write. The stream
// limiter's chunked Write would turn one client message into many packets.
func writeUDPDatagram(c *connection, quota *limits.Quota, remote io.Writer, payload []byte) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	// Account for packet overhead only in the rate limiter. The distributed
	// grant and its usage report must both debit actual bytes.
	charge := max(len(payload), 28)
	transfer, ok := quota.Reserve(len(payload))
	if !ok {
		return errQuotaExceeded
	}
	if err := c.rate.Wait(c.ctx, charge); err != nil {
		transfer.Finish(0)
		return err
	}
	n, err := remote.Write(payload)
	if err != nil {
		c.rate.Refund(charge - n)
	} else if n < len(payload) {
		c.rate.Refund(charge - n)
		err = io.ErrShortWrite
	}
	if c.meter != nil {
		c.meter.addUpload(n)
	}
	transfer.Finish(n)
	return err
}
