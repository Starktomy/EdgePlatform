package singbox

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"edge.local/platform/apps/proxy/internal/limits"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var ErrQuotaExceeded = errors.New("proxy quota exceeded")

type quotaLimit struct {
	remaining atomic.Uint64
}

func newQuotaLimit(units uint64) *quotaLimit {
	limit := &quotaLimit{}
	limit.remaining.Store(units)
	return limit
}

func (q *quotaLimit) take(n int) bool {
	if n < 0 {
		return false
	}
	amount := uint64(n)
	for {
		remaining := q.remaining.Load()
		if amount > remaining {
			return false
		}
		if q.remaining.CompareAndSwap(remaining, remaining-amount) {
			return true
		}
	}
}

func (q *quotaLimit) constrain(units uint64) {
	for {
		remaining := q.remaining.Load()
		if remaining <= units || q.remaining.CompareAndSwap(remaining, units) {
			return
		}
	}
}

func (q *quotaLimit) refund(n int) {
	if n > 0 {
		q.remaining.Add(uint64(n))
	}
}

type Tracker struct {
	mu         sync.Mutex
	revision   uint64
	configured bool
	users      map[string]*trackedUser
	aliases    map[string]string
	accounts   map[string]string
	policies   map[string]limits.Policy
	limits     map[string]*quotaLimit
	slots      *limits.Table
	tcp        map[*trackedTCP]struct{}
	udp        map[*trackedUDP]struct{}
}

type trackedUser struct {
	up, down           atomic.Uint64
	deltaUp, deltaDown atomic.Uint64
	active             atomic.Int64
}

type trackedTCP struct {
	net.Conn
	owner   string
	tra     *Tracker
	stats   *trackedUser
	release func()
	rate    *limits.RateLimiter
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
}

type trackedUDP struct {
	N.PacketConn
	owner   string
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
		aliases:  make(map[string]string),
		accounts: make(map[string]string),
		policies: make(map[string]limits.Policy),
		limits:   make(map[string]*quotaLimit),
		slots:    limits.NewTable(),
		tcp:      make(map[*trackedTCP]struct{}),
		udp:      make(map[*trackedUDP]struct{}),
	}
}

func (t *Tracker) SetAliases(aliases map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.revision++
	t.aliases = make(map[string]string, len(aliases))
	for login, key := range aliases {
		t.aliases[login] = key
	}
}

func (t *Tracker) SetQuotaLimits(limits map[string]*quotaLimit) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limits = make(map[string]*quotaLimit, len(limits))
	for key, limit := range limits {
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

func (t *Tracker) limitFor(owner string) *quotaLimit {
	t.mu.Lock()
	defer t.mu.Unlock()
	if key := t.aliases[owner]; key != "" {
		owner = key
	}
	limit := t.limits[owner]
	if limit == nil && len(t.limits) > 0 {
		return &quotaLimit{}
	}
	return limit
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
func (t *Tracker) reserve(metadata adapter.InboundContext, expire func()) (string, limits.Policy, uint64, func(), error) {
	t.mu.Lock()
	owner := metadata.User
	if alias := t.aliases[owner]; alias != "" {
		owner = alias
	}
	account := t.accounts[owner]
	if account == "" {
		account = owner
	}
	p, ok := t.policies[owner]
	rev, slots, configured := t.revision, t.slots, t.configured
	t.mu.Unlock()
	if !ok && configured {
		return owner, p, rev, nil, limits.ErrSourceDenied
	}
	if ep, ok := strings.CutPrefix(metadata.Inbound, "singbox-"); ok {
		if raw, err := hex.DecodeString(ep); err == nil && len(raw) == 16 {
			p.Binding.Endpoint = [16]byte(raw)
		}
	}
	release, err := slots.Acquire(account, p, metadata.Source.Addr, expire)
	return owner, p, rev, release, err
}

func (t *Tracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	ctx, cancel := context.WithCancel(context.Background())
	owner, policy, rev, release, err := t.reserve(metadata, cancel)
	if err != nil {
		cancel()
		_ = conn.Close()
		return rejectedConn{Conn: conn, err: err}
	}
	u := t.user(owner)
	c := &trackedTCP{Conn: conn, owner: owner, tra: t, stats: u, release: release, rate: limits.NewRateLimiter(policy.RateBPS), ctx: ctx, cancel: cancel}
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
	owner, policy, rev, release, err := t.reserve(metadata, cancel)
	if err != nil {
		cancel()
		_ = conn.Close()
		return rejectedPacketConn{PacketConn: conn, err: err}
	}
	u := t.user(owner)
	c := &trackedUDP{PacketConn: conn, owner: owner, tra: t, stats: u, release: release, rate: limits.NewRateLimiter(policy.RateBPS), ctx: ctx, cancel: cancel}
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

func (c rejectedPacketConn) WritePacket(*buf.Buffer, M.Socksaddr) error { return c.err }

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
		if limit := c.tra.limitFor(c.owner); limit != nil && !limit.take(n) {
			_ = c.Close()
			return 0, ErrQuotaExceeded
		}
		if c.rate != nil {
			if err = c.rate.Wait(c.ctx, n); err != nil {
				_ = c.Close()
				return 0, err
			}
		}
		c.stats.up.Add(uint64(n))
		c.stats.deltaUp.Add(uint64(n))
	}
	return n, err
}

func (c *trackedTCP) Write(p []byte) (int, error) {
	limit := c.tra.limitFor(c.owner)
	if limit != nil && !limit.take(len(p)) {
		_ = c.Close()
		return 0, ErrQuotaExceeded
	}
	var n int
	var err error
	if c.rate != nil {
		n, err = c.rate.Write(c.ctx, c.Conn, p)
	} else {
		n, err = c.Conn.Write(p)
	}
	if limit != nil && n < len(p) {
		limit.refund(len(p) - n)
	}
	if c.rate != nil && n < len(p) {
		c.rate.Refund(len(p) - n)
	}
	if n > 0 {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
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

func (c *trackedUDP) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	if n := buffer.Len(); n > 0 {
		limit := c.tra.limitFor(c.owner)
		if limit != nil && !limit.take(n) {
			_ = c.Close()
			return M.Socksaddr{}, ErrQuotaExceeded
		}
		if c.rate != nil {
			if err = c.rate.Wait(c.ctx, n); err != nil {
				if limit != nil {
					limit.refund(n)
				}
				_ = c.Close()
				return M.Socksaddr{}, err
			}
		}
		c.stats.up.Add(uint64(n))
		c.stats.deltaUp.Add(uint64(n))
	}
	return destination, err
}

func (c *trackedUDP) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	n := buffer.Len()
	limit := c.tra.limitFor(c.owner)
	if limit != nil && !limit.take(n) {
		_ = c.Close()
		return ErrQuotaExceeded
	}
	if c.rate != nil {
		if err := c.rate.Wait(c.ctx, n); err != nil {
			if limit != nil {
				limit.refund(n)
			}
			_ = c.Close()
			return err
		}
	}
	err := c.PacketConn.WritePacket(buffer, destination)
	if err != nil && limit != nil {
		limit.refund(n)
	}
	if err != nil && c.rate != nil {
		c.rate.Refund(n)
	}
	if n > 0 && err == nil {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
	return err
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
