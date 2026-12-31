package singbox

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/transport/v2raywebsocket"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var ErrQuotaExceeded = errors.New("proxy quota exceeded")

type aliasKey struct {
	inbound string
	user    string
}

type Tracker struct {
	sourceDenied     func(netip.Addr) bool
	mu               sync.Mutex
	revision         uint64
	configured       bool
	quotasConfigured bool
	users            map[string]*trackedUser
	aliases          map[aliasKey]string
	accounts         map[string]string
	policies         map[string]limits.Policy
	limits           map[string]*limits.Quota
	slots            *limits.Table
	tcp              map[*trackedTCP]struct{}
	udp              map[*trackedUDP]struct{}
}

type trackedUser struct {
	transfers          sync.WaitGroup
	up, down           atomic.Uint64
	deltaUp, deltaDown atomic.Uint64
	active             atomic.Int64
}

type trackedTCP struct {
	net.Conn
	owner   string
	source  netip.Addr
	tra     *Tracker
	stats   *trackedUser
	release func()
	rate    *limits.RateLimiter
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
}

// The Shadowsocks 2022 server initializes its response writer lazily.
// Close reads that writer, so interrupt a blocked write before waiting for
// it to leave the protocol implementation.
type shadowsocksConn struct {
	net.Conn
	writeMu sync.Mutex
	closed  bool
}

func (c *shadowsocksConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *shadowsocksConn) Close() error {
	_ = c.Conn.SetWriteDeadline(time.Now())
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.Conn.Close()
}

type trackedUDP struct {
	N.PacketConn
	owner   string
	source  netip.Addr
	tra     *Tracker
	stats   *trackedUser
	release func()
	rate    *limits.RateLimiter
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
}

func NewTracker() *Tracker {
	return &Tracker{
		users:    make(map[string]*trackedUser),
		aliases:  make(map[aliasKey]string),
		accounts: make(map[string]string),
		policies: make(map[string]limits.Policy),
		limits:   make(map[string]*limits.Quota),
		slots:    limits.NewTable(),
		tcp:      make(map[*trackedTCP]struct{}),
		udp:      make(map[*trackedUDP]struct{}),
	}
}

func (t *Tracker) SetAliases(aliases map[aliasKey]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revision++
	t.aliases = make(map[aliasKey]string, len(aliases))
	for k, key := range aliases {
		t.aliases[k] = key
	}
}

func (t *Tracker) SetQuotaLimits(quotas map[string]*limits.Quota) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.quotasConfigured = len(quotas) > 0
	t.limits = make(map[string]*limits.Quota, len(quotas))
	for key, limit := range quotas {
		t.limits[key] = limit
	}
}

func (t *Tracker) SetPolicies(policies map[string]limits.Policy, accounts map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revision++
	t.configured = true
	t.policies = make(map[string]limits.Policy, len(policies))
	for key, policy := range policies {
		t.policies[key] = policy
	}
	t.accounts = make(map[string]string, len(accounts))
	for key, account := range accounts {
		t.accounts[key] = account
	}
}

func (t *Tracker) SetConnectionTable(table *limits.Table) {
	if table == nil {
		table = limits.NewTable()
	}
	t.mu.Lock()
	t.slots = table
	t.mu.Unlock()
}

func (t *Tracker) limitFor(owner string) *limits.Quota {
	t.mu.Lock()
	defer t.mu.Unlock()
	limit := t.limits[owner]
	if limit == nil && t.quotasConfigured {
		return &limits.Quota{}
	}
	return limit
}

// Register under the same lock used to retire the connection. A hot
// policy change can then finish the old owner's accounting before it
// publishes a replacement quota for the same login.
func (t *Tracker) beginTransfer(owner string, user *trackedUser, closed *atomic.Bool, n int) (limits.Transfer, bool) {
	t.mu.Lock()
	limit := t.limits[owner]
	if closed.Load() || limit == nil && t.quotasConfigured {
		t.mu.Unlock()
		return limits.Transfer{}, false
	}
	user.transfers.Add(1)
	t.mu.Unlock()
	transfer, ok := limit.Reserve(n)
	if !ok {
		user.transfers.Done()
	}
	return transfer, ok
}

// Admissions must be fenced before waiting for a user's final transfer.
func (t *Tracker) finishUser(name string) {
	t.CloseUser(name)
	t.mu.Lock()
	u := t.users[name]
	t.mu.Unlock()
	if u != nil {
		u.transfers.Wait()
	}
}

func (t *Tracker) shutdown() {
	t.SetPolicies(nil, nil)
	t.CloseDenied(func(netip.Addr) bool { return true })
	t.mu.Lock()
	users := make([]*trackedUser, 0, len(t.users))
	for _, u := range t.users {
		users = append(users, u)
	}
	t.mu.Unlock()
	for _, u := range users {
		u.transfers.Wait()
	}
}

func realPeerAddr(conn any, fallback netip.Addr) netip.Addr {
	for cur := conn; cur != nil; {
		if wsConn, ok := cur.(*v2raywebsocket.WebsocketConn); ok && wsConn != nil && wsConn.Conn != nil {
			if addr := M.SocksaddrFromNet(wsConn.Conn.RemoteAddr()).Addr.Unmap(); addr.IsValid() {
				return addr
			}
			cur = wsConn.Conn
			continue
		}
		if upstream, ok := cur.(interface{ Upstream() any }); ok {
			next := upstream.Upstream()
			if next == cur {
				break
			}
			cur = next
			continue
		}
		if c, ok := cur.(net.Conn); ok && c.RemoteAddr() != nil {
			if addr := M.SocksaddrFromNet(c.RemoteAddr()).Addr.Unmap(); addr.IsValid() {
				return addr
			}
		}
		break
	}
	return fallback.Unmap()
}

func (t *Tracker) user(name string) *trackedUser {
	t.mu.Lock()
	defer t.mu.Unlock()
	u := t.users[name]
	if u == nil {
		u = &trackedUser{}
		t.users[name] = u
	}
	return u
}

// A policy reload can race a remote acquisition. Validate the same
// revision under the tracker lock before exposing the new connection.
func (t *Tracker) reserve(conn any, metadata adapter.InboundContext, expire func()) (string, netip.Addr, limits.Policy, uint64, func(), error) {
	sourceAddr := realPeerAddr(conn, metadata.Source.Addr)
	t.mu.Lock()
	owner := metadata.User
	if alias := t.aliases[aliasKey{inbound: metadata.Inbound, user: owner}]; alias != "" {
		owner = alias
	}
	account := t.accounts[owner]
	if account == "" {
		account = owner
	}
	p, ok := t.policies[owner]
	rev, slots, configured := t.revision, t.slots, t.configured
	limit := t.limits[owner]
	quotasConfigured := t.quotasConfigured
	t.mu.Unlock()
	if (!ok && configured) || (t.sourceDenied != nil && t.sourceDenied(sourceAddr)) {
		return owner, sourceAddr, p, rev, nil, limits.ErrSourceDenied
	}
	if limit != nil && limit.Remaining() == 0 || (quotasConfigured && limit == nil) {
		return owner, sourceAddr, p, rev, nil, ErrQuotaExceeded
	}
	if ep, ok := strings.CutPrefix(metadata.Inbound, "singbox-"); ok {
		if raw, err := hex.DecodeString(ep); err == nil && len(raw) == 16 {
			p.Binding.Endpoint = [16]byte(raw)
		}
	}
	release, err := slots.Acquire(account, p, sourceAddr, expire)
	return owner, sourceAddr, p, rev, release, err
}

func (t *Tracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	ctx, cancel := context.WithCancel(context.Background())
	owner, sourceAddr, policy, rev, release, err := t.reserve(conn, metadata, cancel)
	if err != nil {
		cancel()
		_ = conn.Close()
		return rejectedConn{Conn: conn, err: err}
	}
	u := t.user(owner)
	if metadata.InboundType == C.TypeShadowsocks {
		conn = &shadowsocksConn{Conn: conn}
	}
	c := &trackedTCP{Conn: conn, owner: owner, source: sourceAddr, tra: t, stats: u, release: release, rate: limits.NewRateLimiter(policy.RateBPS), ctx: ctx, cancel: cancel}
	t.mu.Lock()
	if rev != t.revision || ctx.Err() != nil {
		t.mu.Unlock()
		cancel()
		release()
		_ = conn.Close()
		return rejectedConn{Conn: conn, err: limits.ErrSourceDenied}
	}
	u.active.Add(1)
	t.tcp[c] = struct{}{}
	t.mu.Unlock()
	if policy.MaxConnections != 0 || policy.MaxDevices != 0 {
		context.AfterFunc(ctx, func() { _ = c.Close() })
	}
	return c
}

func (t *Tracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	owner, sourceAddr, policy, rev, release, err := t.reserve(conn, metadata, cancel)
	if err != nil {
		cancel()
		_ = conn.Close()
		return rejectedPacketConn{PacketConn: conn, err: err}
	}
	u := t.user(owner)
	c := &trackedUDP{PacketConn: conn, owner: owner, source: sourceAddr, tra: t, stats: u, release: release, rate: limits.NewRateLimiter(policy.RateBPS), ctx: ctx, cancel: cancel}
	t.mu.Lock()
	if rev != t.revision || ctx.Err() != nil {
		t.mu.Unlock()
		cancel()
		release()
		_ = conn.Close()
		return rejectedPacketConn{PacketConn: conn, err: limits.ErrSourceDenied}
	}
	u.active.Add(1)
	t.udp[c] = struct{}{}
	t.mu.Unlock()
	if policy.MaxConnections != 0 || policy.MaxDevices != 0 {
		context.AfterFunc(ctx, func() { _ = c.Close() })
	}
	return c
}

type rejectedConn struct {
	net.Conn
	err error
}

func (c rejectedConn) Read([]byte) (int, error)  { return 0, c.err }
func (c rejectedConn) Write([]byte) (int, error) { return 0, c.err }

type rejectedPacketConn struct {
	N.PacketConn
	err error
}

func (c rejectedPacketConn) ReadPacket(*buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, c.err
}

func (c rejectedPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	if buffer != nil {
		buffer.Release()
	}
	return c.err
}

// RoutedFlow is unused because this worker exposes stream and packet listeners only.
func (t *Tracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

func (c *trackedTCP) Read(p []byte) (int, error) {
	if c.rate != nil {
		if chunk := c.rate.ChunkSize(); len(p) > chunk {
			p = p[:chunk]
		}
	}
	n, err := c.Conn.Read(p)
	if n > 0 {
		transfer, ok := c.tra.beginTransfer(c.owner, c.stats, &c.closed, n)
		if !ok {
			_ = c.Close()
			return 0, ErrQuotaExceeded
		}
		defer c.stats.transfers.Done()
		if c.rate != nil {
			if err = c.rate.Wait(c.ctx, n); err != nil {
				transfer.Finish(0)
				_ = c.Close()
				return 0, err
			}
		}
		c.stats.up.Add(uint64(n))
		c.stats.deltaUp.Add(uint64(n))
		transfer.Finish(n)
	}
	return n, err
}

func (c *trackedTCP) Write(p []byte) (int, error) {
	transfer, ok := c.tra.beginTransfer(c.owner, c.stats, &c.closed, len(p))
	if !ok {
		_ = c.Close()
		return 0, ErrQuotaExceeded
	}
	defer c.stats.transfers.Done()
	var n int
	var err error
	if c.rate != nil {
		n, err = c.rate.Write(c.ctx, c.Conn, p)
	} else {
		n, err = c.Conn.Write(p)
	}
	if n > 0 {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
	transfer.Finish(n)
	return n, err
}

func (c *trackedTCP) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.cancel != nil {
			c.cancel()
		}
		if c.release != nil {
			c.release()
		}
		c.tra.mu.Lock()
		delete(c.tra.tcp, c)
		c.tra.mu.Unlock()
		c.stats.active.Add(-1)
		return c.Conn.Close()
	}
	return nil
}

// The packet copier allocates room for framing before passing the buffer
// through accounting. Preserve the full nested protocol overhead without
// making the accounting wrapper replaceable.
func (c *trackedUDP) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *trackedUDP) RearHeadroom() int  { return N.CalculateRearHeadroom(c.PacketConn) }

func (c *trackedUDP) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	n := buffer.Len()
	charge := max(n, 28)
	transfer, ok := c.tra.beginTransfer(c.owner, c.stats, &c.closed, n)
	if !ok {
		_ = c.Close()
		return M.Socksaddr{}, ErrQuotaExceeded
	}
	defer c.stats.transfers.Done()
	if c.rate != nil {
		if err = c.rate.Wait(c.ctx, charge); err != nil {
			transfer.Finish(0)
			_ = c.Close()
			return M.Socksaddr{}, err
		}
	}
	if n > 0 {
		c.stats.up.Add(uint64(n))
		c.stats.deltaUp.Add(uint64(n))
	}
	transfer.Finish(n)
	return destination, err
}

func (c *trackedUDP) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	n := buffer.Len()
	charge := max(n, 28)
	transfer, ok := c.tra.beginTransfer(c.owner, c.stats, &c.closed, n)
	if !ok {
		buffer.Release()
		_ = c.Close()
		return ErrQuotaExceeded
	}
	defer c.stats.transfers.Done()
	if c.rate != nil {
		if err := c.rate.Wait(c.ctx, charge); err != nil {
			buffer.Release()
			transfer.Finish(0)
			_ = c.Close()
			return err
		}
	}
	err := c.PacketConn.WritePacket(buffer, destination)
	if err != nil {
		c.rate.Refund(charge)
		transfer.Finish(0)
		return err
	}
	if n > 0 {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
	transfer.Finish(n)
	return nil
}

func (c *trackedUDP) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		if c.cancel != nil {
			c.cancel()
		}
		if c.release != nil {
			c.release()
		}
		c.tra.mu.Lock()
		delete(c.tra.udp, c)
		c.tra.mu.Unlock()
		c.stats.active.Add(-1)
		return c.PacketConn.Close()
	}
	return nil
}

func (t *Tracker) CloseDenied(denied func(netip.Addr) bool) int {
	if denied == nil {
		return 0
	}
	t.mu.Lock()
	var closeTCP []*trackedTCP
	for c := range t.tcp {
		if denied(c.source) {
			closeTCP = append(closeTCP, c)
		}
	}
	var closeUDP []*trackedUDP
	for c := range t.udp {
		if denied(c.source) {
			closeUDP = append(closeUDP, c)
		}
	}
	t.mu.Unlock()
	for _, c := range closeTCP {
		_ = c.Close()
	}
	for _, c := range closeUDP {
		_ = c.Close()
	}
	return len(closeTCP) + len(closeUDP)
}

func (t *Tracker) CloseUser(user string) int {
	t.mu.Lock()
	var closeTCP []*trackedTCP
	for c := range t.tcp {
		if c.owner == user {
			closeTCP = append(closeTCP, c)
		}
	}
	var closeUDP []*trackedUDP
	for c := range t.udp {
		if c.owner == user {
			closeUDP = append(closeUDP, c)
		}
	}
	t.mu.Unlock()
	for _, c := range closeTCP {
		_ = c.Close()
	}
	for _, c := range closeUDP {
		_ = c.Close()
	}
	return len(closeTCP) + len(closeUDP)
}

func (t *Tracker) ActiveConnections() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := int64(len(t.tcp) + len(t.udp))
	return n
}

type UserStats struct {
	Up, Down uint64
	Active   int64
}

func (t *Tracker) Stats(user string) UserStats {
	t.mu.Lock()
	u := t.users[user]
	t.mu.Unlock()
	if u == nil {
		return UserStats{}
	}
	return UserStats{Up: u.up.Load(), Down: u.down.Load(), Active: u.active.Load()}
}

// TakeUsage atomically returns traffic accumulated since the previous call and
// resets only the delta counters. Lifetime connection statistics stay intact.
func (t *Tracker) RestoreUsage(key string, upload, download uint64) {
	t.mu.Lock()
	user := t.users[key]
	if user == nil {
		user = &trackedUser{}
		t.users[key] = user
	}
	t.mu.Unlock()
	if upload != 0 {
		user.deltaUp.Add(upload)
	}
	if download != 0 {
		user.deltaDown.Add(download)
	}
}

func (t *Tracker) TakeUsage() map[string][2]uint64 {
	t.mu.Lock()
	users := make(map[string][2]uint64, len(t.users))
	for key, user := range t.users {
		users[key] = [2]uint64{user.deltaUp.Swap(0), user.deltaDown.Swap(0)}
	}
	t.mu.Unlock()
	return users
}
