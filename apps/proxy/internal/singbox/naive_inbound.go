package singbox

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	boxtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/naive"
	_ "github.com/sagernet/sing-box/protocol/naive/quic"
	"github.com/sagernet/sing/common/auth"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.UpdatableInbound[naiveUser] = (*naiveInbound)(nil)

type naiveUser struct {
	auth.User
	Owner string `json:"owner"`
}

type naiveOptions struct {
	option.NaiveInboundOptions
	Users []naiveUser `json:"users"`
}

type naiveSnapshot struct {
	*naive.Inbound
	users []naiveUser
}

// The pinned Naive implementation mutates its authenticator without
// synchronizing with CONNECT requests. Keep the HTTP listeners alive and
// atomically replace the immutable sing-box handler on each user change.
type naiveInbound struct {
	inbound.Adapter
	ctx     context.Context
	router  adapter.Router
	logger  log.ContextLogger
	options option.NaiveInboundOptions
	handler atomic.Pointer[naiveSnapshot]
}

func newNaiveInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options naiveOptions) (adapter.Inbound, error) {
	if options.TLS == nil || !options.TLS.Enabled || options.TLS.KernelTx || options.TLS.KernelRx ||
		(options.Network != "tcp" && options.Network != "udp") ||
		(options.Network == "tcp" && options.QUICCongestionControl != "") || !validNaiveCongestion(options.QUICCongestionControl) {
		return nil, ErrInvalid
	}
	n := &naiveInbound{
		Adapter: inbound.NewAdapter("naive", tag),
		ctx:     ctx, router: router, logger: logger, options: options.NaiveInboundOptions,
	}
	if err := n.UpdateUsers(options.Users); err != nil {
		return nil, err
	}
	return n, nil
}

func (n *naiveInbound) UpdateUsers(users []naiveUser) error {
	if len(users) == 0 {
		n.handler.Store(nil)
		return nil
	}
	if current := n.handler.Load(); current != nil && slices.Equal(current.users, users) {
		return nil
	}
	credentials := make([]auth.User, len(users))
	owners := make(map[string]string, len(users))
	for i, user := range users {
		if user.Owner == "" || user.Username == "" || user.Password == "" || owners[user.Username] != "" {
			return ErrInvalid
		}
		credentials[i], owners[user.Username] = user.User, user.Owner
	}
	// Only use the upstream request handler. Do not start another socket or
	// certificate watcher. Both HTTP/2 and HTTP/3 carry the same CONNECT frames.
	next, err := naive.NewInbound(n.ctx, naiveUserRouter{n.router, owners}, n.logger, n.Tag(), option.NaiveInboundOptions{
		Network: "tcp", Users: credentials,
	})
	if err != nil {
		return err
	}
	h, ok := next.(*naive.Inbound)
	if !ok {
		return ErrInvalid
	}
	n.handler.Store(&naiveSnapshot{h, slices.Clone(users)})
	return nil
}

// Resolve the owner from the same snapshot that authenticated this CONNECT.
// A pending request must never inherit a recycled username's new policy.
type naiveUserRouter struct {
	adapter.Router
	owners map[string]string
}

func (r naiveUserRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.User = r.owners[metadata.User]
	if metadata.User == "" {
		N.CloseOnHandshakeFailure(conn, onClose, ErrInvalid)
		return
	}
	r.Router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (r naiveUserRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.User = r.owners[metadata.User]
	if metadata.User == "" {
		N.CloseOnHandshakeFailure(conn, onClose, ErrInvalid)
		return
	}
	r.Router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (n *naiveInbound) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	handler := n.handler.Load()
	if handler == nil {
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	handler.ServeHTTP(w, r)
}

func (n *naiveInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	config, err := boxtls.NewServer(n.ctx, n.logger, *n.options.TLS)
	if err != nil {
		return err
	}
	scope.Add(config.Close)
	if err := config.Start(); err != nil {
		return err
	}
	socket := listener.New(listener.Options{Context: n.ctx, Logger: n.logger, Listen: n.options.ListenOptions})
	scope.Add(socket.Close)
	if n.options.Network == "udp" {
		h3, err := naive.ConfigureHTTP3ListenerFunc(n.ctx, n.logger, socket, n, config, n.options)
		if err != nil {
			return err
		}
		scope.Add(h3.Close)
		return nil
	}
	if !slices.Contains(config.NextProtos(), "h2") {
		config.SetNextProtos(append([]string{"h2"}, config.NextProtos()...))
	}
	tcp, err := socket.ListenTCP()
	if err != nil {
		return err
	}
	server := &http.Server{
		Handler:           n,
		BaseContext:       func(net.Listener) context.Context { return scope.Context() },
		ReadHeaderTimeout: config.HandshakeTimeout(),
	}
	scope.Add(server.Close)
	go func() {
		err := server.Serve(naiveTLSListener{tcp, config})
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			n.logger.Error("Naive HTTP listener failed: ", err)
		}
	}()
	return nil
}

// Get the current certificate for each socket. The sing-box watcher swaps the
// TLS config when certificates change, and net/http needs a concrete *tls.Conn.
type naiveTLSListener struct {
	net.Listener
	config boxtls.ServerConfig
}

func (l naiveTLSListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	secure, err := l.config.Server(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return secure, nil
}
