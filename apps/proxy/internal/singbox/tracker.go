package singbox

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"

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
	mu      sync.Mutex
	users   map[string]*trackedUser
	aliases map[string]string
	limits  map[string]*quotaLimit
	tcp     map[*trackedTCP]struct{}
	udp     map[*trackedUDP]struct{}
}

type trackedUser struct {
	up, down           atomic.Uint64
	deltaUp, deltaDown atomic.Uint64
	active             atomic.Int64
}

type trackedTCP struct {
	net.Conn
	owner  string
	tra    *Tracker
	stats  *trackedUser
	closed atomic.Bool
}

type trackedUDP struct {
	N.PacketConn
	owner  string
	tra    *Tracker
	stats  *trackedUser
	closed atomic.Bool
}

func NewTracker() *Tracker {
	return &Tracker{
		users:   make(map[string]*trackedUser),
		aliases: make(map[string]string),
		limits:  make(map[string]*quotaLimit),
		tcp:     make(map[*trackedTCP]struct{}),
		udp:     make(map[*trackedUDP]struct{}),
	}
}

func (t *Tracker) SetAliases(aliases map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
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

func (t *Tracker) canonical(login string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if key := t.aliases[login]; key != "" {
		return key
	}
	return login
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

func (t *Tracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	owner := t.canonical(metadata.User)
	u := t.user(owner)
	u.active.Add(1)
	c := &trackedTCP{Conn: conn, owner: owner, tra: t, stats: u}
	t.mu.Lock()
	t.tcp[c] = struct{}{}
	t.mu.Unlock()
	return c
}

func (t *Tracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	owner := t.canonical(metadata.User)
	u := t.user(owner)
	u.active.Add(1)
	c := &trackedUDP{PacketConn: conn, owner: owner, tra: t, stats: u}
	t.mu.Lock()
	t.udp[c] = struct{}{}
	t.mu.Unlock()
	return c
}

// RoutedFlow is unused because this worker exposes stream and packet listeners only.
func (t *Tracker) RoutedFlow(_ context.Context, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	return nil
}

func (c *trackedTCP) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if limit := c.tra.limitFor(c.owner); limit != nil && !limit.take(n) {
			_ = c.Conn.Close()
			return 0, ErrQuotaExceeded
		}
		c.stats.up.Add(uint64(n))
		c.stats.deltaUp.Add(uint64(n))
	}
	return n, err
}

func (c *trackedTCP) Write(p []byte) (int, error) {
	limit := c.tra.limitFor(c.owner)
	if limit != nil && !limit.take(len(p)) {
		_ = c.Conn.Close()
		return 0, ErrQuotaExceeded
	}
	n, err := c.Conn.Write(p)
	if limit != nil && n < len(p) {
		limit.refund(len(p) - n)
	}
	if n > 0 {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
	return n, err
}

func (c *trackedTCP) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.tra.mu.Lock()
		delete(c.tra.tcp, c)
		c.tra.mu.Unlock()
		c.stats.active.Add(-1)
	}
	return c.Conn.Close()
}

func (c *trackedUDP) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if n := buffer.Len(); n > 0 {
		if limit := c.tra.limitFor(c.owner); limit != nil && !limit.take(n) {
			_ = c.PacketConn.Close()
			return M.Socksaddr{}, ErrQuotaExceeded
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
		_ = c.PacketConn.Close()
		return ErrQuotaExceeded
	}
	err := c.PacketConn.WritePacket(buffer, destination)
	if err != nil && limit != nil {
		limit.refund(n)
	}
	if n > 0 && err == nil {
		c.stats.down.Add(uint64(n))
		c.stats.deltaDown.Add(uint64(n))
	}
	return err
}

func (c *trackedUDP) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.tra.mu.Lock()
		delete(c.tra.udp, c)
		c.tra.mu.Unlock()
		c.stats.active.Add(-1)
	}
	return c.PacketConn.Close()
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
