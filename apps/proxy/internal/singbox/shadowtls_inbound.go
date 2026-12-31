package singbox

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/shadowtls"
	N "github.com/sagernet/sing/common/network"
)

type shadowTLSOptions struct {
	option.ShadowTLSInboundOptions
	Inner option.ShadowsocksInboundOptions `json:"inner"`
}

// Only ShadowTLS owns a listener. Inject authenticated connections into the
// unstarted Shadowsocks handler, preserving the endpoint tag for accounting.
func newShadowTLSInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options shadowTLSOptions) (adapter.Inbound, error) {
	if options.Version != 3 || !options.StrictMode || options.Handshake.Detour != publicOutboundTag ||
		options.HandshakeForServerName != nil || options.WildcardSNI != option.ShadowTLSWildcardSNIOff ||
		options.Detour != "" || options.Inner.Detour != "" || options.Inner.Network != "tcp" ||
		len(options.Users) == 0 || len(options.Users) != len(options.Inner.Users) {
		return nil, ErrInvalid
	}
	for i, user := range options.Users {
		if user.Name == "" || options.Inner.Users[i].Name != user.Name {
			return nil, ErrInvalid
		}
	}
	inner, err := shadowsocks.NewInbound(ctx, shadowTLSIdentityRouter{router}, logger, tag, options.Inner)
	if err != nil {
		return nil, err
	}
	handler, ok := inner.(adapter.TCPInjectableInbound)
	if !ok {
		return nil, ErrInvalid
	}
	return shadowtls.NewInbound(ctx, shadowTLSInjectRouter{router, handler}, logger, tag, options.ShadowTLSInboundOptions)
}

type shadowTLSInjectRouter struct {
	adapter.Router
	inner adapter.TCPInjectableInbound
}

type shadowTLSUserKey struct{}

func (r shadowTLSInjectRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if metadata.User == "" {
		N.CloseOnHandshakeFailure(conn, onClose, ErrInvalid)
		return
	}
	ctx = context.WithValue(ctx, shadowTLSUserKey{}, metadata.User)
	metadata.User = ""
	r.inner.NewConnection(ctx, conn, metadata, onClose)
}

// The upstream handler uses the synchronous router for plain connections and
// the callback variants for multiplexed streams. Check both, including UoT.
type shadowTLSIdentityRouter struct {
	adapter.Router
}

func shadowTLSUserMatches(ctx context.Context, metadata adapter.InboundContext) bool {
	return metadata.User != "" && ctx.Value(shadowTLSUserKey{}) == metadata.User
}

func (r shadowTLSIdentityRouter) RouteConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext) error {
	if !shadowTLSUserMatches(ctx, metadata) {
		return ErrInvalid
	}
	return r.Router.RouteConnection(ctx, conn, metadata)
}

func (r shadowTLSIdentityRouter) RoutePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext) error {
	if !shadowTLSUserMatches(ctx, metadata) {
		return ErrInvalid
	}
	return r.Router.RoutePacketConnection(ctx, conn, metadata)
}

func (r shadowTLSIdentityRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if !shadowTLSUserMatches(ctx, metadata) {
		N.CloseOnHandshakeFailure(conn, onClose, ErrInvalid)
		return
	}
	r.Router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (r shadowTLSIdentityRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if !shadowTLSUserMatches(ctx, metadata) {
		N.CloseOnHandshakeFailure(conn, onClose, ErrInvalid)
		return
	}
	r.Router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}
