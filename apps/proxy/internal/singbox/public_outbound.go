package singbox

import (
	"context"
	"net"
	"net/netip"

	"edge.local/platform/apps/proxy/internal/egress"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const publicType = "edge-public"

// All public sockets go through the same DNS, destination and source-family
// checks as HTTP and SOCKS. A missing family must never use the host default.
type publicOutbound struct {
	outbound.Adapter
	sources egress.Sources
}

func registerPublic(registry *outbound.Registry, sources egress.Sources) {
	outbound.Register(registry, publicType, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ struct{}) (adapter.Outbound, error) {
		return &publicOutbound{
			Adapter: outbound.NewAdapter(publicType, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
			sources: sources,
		}, nil
	})
}

func (o *publicOutbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if rej, ok := conn.(rejectedConn); ok {
		N.CloseOnHandshakeFailure(conn, onClose, rej.err)
		return
	}
	if manager := service.FromContext[adapter.ConnectionManager](ctx); manager != nil {
		manager.NewConnection(ctx, o, conn, metadata, onClose)
		return
	}
	N.CloseOnHandshakeFailure(conn, onClose, egress.ErrDenied)
}

func (o *publicOutbound) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if rej, ok := conn.(rejectedPacketConn); ok {
		N.CloseOnHandshakeFailure(conn, onClose, rej.err)
		return
	}
	if manager := service.FromContext[adapter.ConnectionManager](ctx); manager != nil {
		manager.NewPacketConnection(ctx, o, conn, metadata, onClose)
		return
	}
	N.CloseOnHandshakeFailure(conn, onClose, egress.ErrDenied)
}

func (o *publicOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return o.sources.Dial(ctx, network, destination.String())
}

func (o *publicOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, _, err := o.ListenPacketWithDestination(ctx, destination)
	return conn, err
}

func (o *publicOutbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	conn, err := o.DialContext(ctx, "udp", destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	peer := conn.RemoteAddr().(*net.UDPAddr).AddrPort()
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	return &publicPacket{Conn: conn, peer: peer}, peer.Addr(), nil
}

// The sing-box router maps a domain to the returned numeric address for
// this flow. Keep the UDP socket connected to that approved destination.
type publicPacket struct {
	net.Conn
	peer netip.AddrPort
}

func (p *publicPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}

func (p *publicPacket) WriteTo(b []byte, dst net.Addr) (int, error) {
	if dst == nil {
		return 0, egress.ErrDenied
	}
	addr := M.SocksaddrFromNet(dst)
	if addr.Addr.Unmap() != p.peer.Addr() || addr.Port != p.peer.Port() {
		return 0, egress.ErrDenied
	}
	return p.Write(b)
}
