package singbox

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mieruconstant "github.com/enfein/mieru/v3/apis/constant"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"google.golang.org/protobuf/proto"
)

// Upstream sing-box/protocol/mieru omits ListenIPAddress from mierupb.ServerConfig,
// causing mieru/v3 to bind wildcard 0.0.0.0/[::]. Confine Mieru strictly to 127.0.0.1.
type mieruInbound struct {
	inbound.Adapter
	ctx      context.Context
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener
	server   mieruserver.Server

	mu sync.Mutex
}

func newMieruInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MieruInboundOptions) (adapter.Inbound, error) {
	config, err := buildLoopbackMieruServerConfig(options)
	if err != nil {
		return nil, fmt.Errorf("failed to build mieru server config: %w", err)
	}
	s := mieruserver.NewServer()
	if err := s.Store(config); err != nil {
		return nil, fmt.Errorf("failed to store mieru server config: %w", err)
	}
	in := &mieruInbound{
		Adapter: inbound.NewAdapter(C.TypeMieru, tag),
		ctx:     ctx,
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		server:  s,
	}
	in.listener = listener.New(listener.Options{
		Context: ctx,
		Logger:  logger,
		Network: []string{N.NetworkTCP, N.NetworkUDP},
		Listen:  options.ListenOptions,
	})
	return in, nil
}

func (h *mieruInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.server.Start(); err != nil {
		return fmt.Errorf("failed to start mieru server: %w", err)
	}
	scope.Add(h.Close)
	h.logger.Info("mieru server is started")
	go h.acceptLoop()
	return nil
}

func (h *mieruInbound) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.server.IsRunning() {
		return h.server.Stop()
	}
	return nil
}

func (h *mieruInbound) acceptLoop() {
	for {
		conn, request, err := h.server.Accept()
		if err != nil {
			if !h.server.IsRunning() {
				return
			}
			h.logger.Debug("failed to accept mieru connection: ", err)
			continue
		}
		go h.handleConnection(conn, request)
	}
}

func (h *mieruInbound) handleConnection(conn net.Conn, request *mierumodel.Request) {
	ctx := log.ContextWithNewID(h.ctx)
	resp := &mierumodel.Response{
		Reply: mieruconstant.Socks5ReplySuccess,
		BindAddr: mierumodel.AddrSpec{
			IP:   net.IPv4zero,
			Port: 0,
		},
	}
	if err := resp.WriteToSocks5(conn); err != nil {
		_ = conn.Close()
		h.logger.DebugContext(ctx, "failed to write mieru response: ", err)
		return
	}
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	metadata.UDPDisableDomainUnmapping = h.listener.ListenOptions().UDPDisableDomainUnmapping
	if remoteAddr := conn.RemoteAddr(); remoteAddr != nil {
		metadata.Source = M.SocksaddrFromNet(remoteAddr)
	}
	if request.DstAddr.FQDN != "" {
		metadata.Destination = M.Socksaddr{
			Fqdn: request.DstAddr.FQDN,
			Port: uint16(request.DstAddr.Port),
		}
	} else if request.DstAddr.IP != nil {
		addr, _ := netip.AddrFromSlice(request.DstAddr.IP)
		metadata.Destination = M.Socksaddr{
			Addr: addr.Unmap(),
			Port: uint16(request.DstAddr.Port),
		}
	}
	if userCtx, ok := conn.(mierucommon.UserContext); ok {
		metadata.User = userCtx.UserName()
	}
	switch request.Command {
	case mieruconstant.Socks5ConnectCmd:
		h.router.RouteConnectionEx(ctx, conn, metadata, nil)
	case mieruconstant.Socks5UDPAssociateCmd:
		pc := mierucommon.NewPacketOverStreamTunnel(conn)
		h.router.RoutePacketConnectionEx(ctx, &mieruLoopbackPacketConn{
			PacketConn:  pc,
			destination: metadata.Destination,
		}, metadata, nil)
	default:
		_ = conn.Close()
		h.logger.WarnContext(ctx, "unsupported mieru command: ", request.Command)
	}
}

type mieruLoopbackPacketConn struct {
	net.PacketConn
	destination M.Socksaddr
}

var _ N.PacketConn = (*mieruLoopbackPacketConn)(nil)

func (c *mieruLoopbackPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, _, err := c.PacketConn.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	if buffer.Len() < 3 {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	buffer.Advance(3)
	var addr mierumodel.AddrSpec
	if err := addr.ReadFromSocks5(buffer); err != nil {
		return M.Socksaddr{}, err
	}
	if addr.FQDN != "" {
		return M.Socksaddr{Fqdn: addr.FQDN, Port: uint16(addr.Port)}, nil
	}
	if addr.IP != nil {
		netAddr, _ := netip.AddrFromSlice(addr.IP)
		return M.Socksaddr{Addr: netAddr.Unmap(), Port: uint16(addr.Port)}, nil
	}
	return M.Socksaddr{}, nil
}

func (c *mieruLoopbackPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	header := buf.NewSize(3 + M.MaxSocksaddrLength)
	defer header.Release()
	common.Must(header.WriteZeroN(3))
	var addr mierumodel.AddrSpec
	if destination.IsFqdn() {
		addr.FQDN = destination.Fqdn
	} else {
		addr.IP = destination.Addr.AsSlice()
	}
	addr.Port = int(destination.Port)
	if err := addr.WriteToSocks5(header); err != nil {
		return err
	}
	packet := buf.NewSize(header.Len() + buffer.Len())
	defer packet.Release()
	common.Must1(packet.Write(header.Bytes()))
	common.Must1(packet.Write(buffer.Bytes()))
	_, err := c.PacketConn.WriteTo(packet.Bytes(), nil)
	return err
}

func buildLoopbackMieruServerConfig(options option.MieruInboundOptions) (*mieruserver.ServerConfig, error) {
	if options.ListenOptions.Listen == nil ||
		options.ListenOptions.Listen.Build(netip.IPv4Unspecified()) != netip.MustParseAddr("127.0.0.1") {
		return nil, E.New("mieru listen address must be 127.0.0.1")
	}
	if options.ListenOptions.ListenPort == 0 {
		return nil, E.New("listen_port must be set")
	}
	var transportProtocol *mierupb.TransportProtocol
	switch options.Transport {
	case "TCP":
		transportProtocol = mierupb.TransportProtocol_TCP.Enum()
	case "UDP":
		transportProtocol = mierupb.TransportProtocol_UDP.Enum()
	default:
		return nil, E.New("transport must be TCP or UDP")
	}
	if len(options.Users) == 0 {
		return nil, E.New("users is empty")
	}
	users := make([]*mierupb.User, 0, len(options.Users))
	for _, user := range options.Users {
		if user.Name == "" || user.Password == "" {
			return nil, E.New("username or password is empty")
		}
		users = append(users, &mierupb.User{
			Name:     proto.String(user.Name),
			Password: proto.String(user.Password),
		})
	}
	var trafficPattern *mierupb.TrafficPattern
	if options.TrafficPattern != "" {
		var err error
		trafficPattern, err = mierutp.Decode(options.TrafficPattern)
		if err != nil {
			return nil, fmt.Errorf("failed to decode traffic pattern %q: %w", options.TrafficPattern, err)
		}
		if err := mierutp.Validate(trafficPattern); err != nil {
			return nil, fmt.Errorf("invalid traffic pattern %q: %w", options.TrafficPattern, err)
		}
	}
	return &mieruserver.ServerConfig{
		Config: &mierupb.ServerConfig{
			ListenIPAddress: proto.String("127.0.0.1"),
			PortBindings: []*mierupb.PortBinding{{
				Port:     proto.Int32(int32(options.ListenOptions.ListenPort)),
				Protocol: transportProtocol,
			}},
			Users:          users,
			TrafficPattern: trafficPattern,
		},
	}, nil
}
