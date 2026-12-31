package singbox

import (
	"context"
	"net"
	"path/filepath"

	"edge.local/platform/apps/proxy/internal/egress"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	boxtls "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-quic/hysteria"
	hy2 "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The standard inbound uses http.Dir and the default HTTP transport. For
// sites use the same QUIC service with a confined handler and the worker's
// public-only dialer. Credentials are immutable for the listener lifetime.
type siteInbound struct {
	inbound.Adapter
	ctx      context.Context
	router   adapter.Router
	logger   log.ContextLogger
	options  option.Hysteria2InboundOptions
	listener *listener.Listener
	service  *hy2.Service[string]
}

func newHysteria2Inbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.Hysteria2InboundOptions) (adapter.Inbound, error) {
	if options.Masquerade == nil {
		return hysteria2.NewInbound(ctx, router, logger, tag, options)
	}
	if options.TLS == nil || !options.TLS.Enabled || options.TLS.CertificatePath == "" {
		return nil, ErrInvalid
	}
	return &siteInbound{
		Adapter: inbound.NewAdapter(C.TypeHysteria2, tag),
		ctx:     ctx, router: router, logger: logger, options: options,
		listener: listener.New(listener.Options{Context: ctx, Logger: logger, Listen: options.ListenOptions}),
	}, nil
}

func (h *siteInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	opts := h.options
	state := filepath.Dir(filepath.Dir(opts.TLS.CertificatePath))
	sources, ok := h.ctx.Value(publicSourcesKey{}).(egress.Sources)
	if !ok {
		return ErrInvalid
	}
	handler, err := newMasquerade(scope, state, opts.Masquerade, sources)
	if err != nil {
		return err
	}
	cfg, err := boxtls.NewServer(h.ctx, h.logger, *opts.TLS)
	if err != nil {
		return err
	}
	if err = cfg.Start(); err != nil {
		return err
	}
	scope.Add(cfg.Close)
	var password string
	if opts.Obfs != nil {
		if opts.Obfs.Type != hy2.ObfsTypeSalamander || opts.Obfs.Password == "" {
			return ErrInvalid
		}
		password = opts.Obfs.Password
	}
	h.service, err = hy2.NewService[string](hy2.ServiceOptions{
		Context: h.ctx, Logger: h.logger, TLSConfig: cfg,
		SendBPS:            uint64(opts.UpMbps) * hysteria.MbpsToBps,
		ReceiveBPS:         uint64(opts.DownMbps) * hysteria.MbpsToBps,
		SalamanderPassword: password, UDPTimeout: C.UDPTimeout, Handler: h,
		MasqueradeHandler: handler,
	})
	if err != nil {
		return err
	}
	names, passwords := make([]string, len(opts.Users)), make([]string, len(opts.Users))
	for i, u := range opts.Users {
		names[i], passwords[i] = u.Name, u.Password
	}
	h.service.UpdateUsers(names, passwords)
	conn, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	if err := h.service.Start(conn); err != nil {
		return err
	}
	scope.Add(h.service.Close)
	return nil
}

func (h *siteInbound) InterfaceUpdated(context.Context) {
	if h.service != nil {
		h.service.Reset()
	}
}

func (h *siteInbound) metadata(ctx context.Context, source, destination M.Socksaddr) adapter.InboundContext {
	name, _ := auth.UserFromContext[string](ctx)
	return adapter.InboundContext{
		Inbound: h.Tag(), InboundType: h.Type(), OriginDestination: h.listener.UDPAddr(),
		Source: source, Destination: destination, User: name,
	}
}

func (h *siteInbound) NewConnectionEx(ctx context.Context, conn net.Conn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.router.RouteConnectionEx(log.ContextWithNewID(ctx), conn, h.metadata(ctx, source, destination), onClose)
}

func (h *siteInbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.router.RoutePacketConnectionEx(log.ContextWithNewID(ctx), conn, h.metadata(ctx, source, destination), onClose)
}
