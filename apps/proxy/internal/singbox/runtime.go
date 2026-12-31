package singbox

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"edge.local/platform/apps/proxy/internal/egress"
	"edge.local/platform/apps/proxy/internal/limits"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	dnslocal "github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

type Change struct {
	Credential [16]byte
	Generation uint64
	Closed     int
}

type activeUser struct {
	user      User
	signature string
}

func (a activeUser) same(b activeUser) bool {
	return a.signature == b.signature && a.user.Policy.Equal(b.user.Policy)
}

type Runtime struct {
	mu          sync.Mutex
	box         *box.Box
	ctx         context.Context
	cancel      context.CancelFunc
	tracker     *Tracker
	queuedUsage []UsageRecord
	grants      map[[16]byte]*limits.Quota
	userMeta    map[string]User
	cfg         *Config
	spec        [32]byte
	target      netip.AddrPort
	active      map[string]activeUser
	timer       *time.Timer
	closed      bool
}

type rawOptions struct {
	Log       map[string]any   `json:"log"`
	Inbounds  []map[string]any `json:"inbounds"`
	Outbounds []map[string]any `json:"outbounds"`
	Route     map[string]any   `json:"route"`
}

type publicSourcesKey struct{}

func newContext(sources egress.Sources) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), publicSourcesKey{}, sources))
	in := inbound.NewRegistry()
	for _, handler := range protocolHandlers {
		handler.RegisterInbound(in)
	}
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	registerPublic(out, sources)
	block.RegisterOutbound(out)
	dnsRegistry := dns.NewTransportRegistry()
	dnslocal.RegisterTransport(dnsRegistry)
	ctx = box.Context(ctx, in, out, endpoint.NewRegistry(), dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
	return ctx, cancel
}

func userSignature(user User) string {
	parts := make([]string, 0, len(user.Endpoints))
	for endpoint := range user.Endpoints {
		parts = append(parts, endpoint)
	}
	sort.Strings(parts)
	return user.Protocol + "|" + string(user.Grant[:]) + "|" + string(user.PolicyID[:]) + "|" +
		string(user.Material) + "|" + strings.Join(parts, ",")
}

func activeUsers(cfg *Config, now time.Time) map[string]activeUser {
	out := make(map[string]activeUser)
	for _, user := range cfg.ActiveUsers(now) {
		out[user.Key] = activeUser{user: user, signature: userSignature(user)}
	}
	return out
}

func usersForInbound(active map[string]activeUser, inbound Inbound) []User {
	endpoint := hex.EncodeToString(inbound.EndpointID[:])
	keys := make([]string, 0)
	for key, entry := range active {
		if _, ok := entry.user.Endpoints[endpoint]; ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	users := make([]User, 0, len(keys))
	for _, key := range keys {
		users = append(users, active[key].user)
	}
	return users
}

const publicOutboundTag = "public-egress"

// sing-box initializes both kernel extensions on the first connection.
// Reject unsupported profiles before shutting down the current listeners.
func accelerationAvailable(inbounds []Inbound) bool {
	var tx, rx, brutal bool
	for _, in := range inbounds {
		tx = tx || in.Options.KernelTx
		rx = rx || in.Options.KernelRx
		brutal = brutal || in.Options.BrutalEnabled
	}
	if (tx || rx) && !kernelTLSAvailable(rx) {
		return false
	}
	if brutal {
		available, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_congestion_control")
		return err == nil && slices.Contains(strings.Fields(string(available)), "brutal")
	}
	return true
}

func compile(cfg *Config, target netip.AddrPort, now time.Time, grants map[[16]byte]*limits.Quota) (*Runtime, error) {
	if !accelerationAvailable(cfg.Inbounds) {
		return nil, ErrInvalid
	}
	active := activeUsers(cfg, now)
	// Immutable authenticators cannot safely mutate their credential stores
	// while handshakes run. Install the snapshot's overlapping windows once.
	// Only active users get a forwarding policy, including at initial startup.
	static := make(map[string]activeUser)
	for _, u := range cfg.Users {
		if u.overlaps(cfg, now) {
			static[u.Key] = activeUser{user: u}
		}
	}
	directOutbound := map[string]any{"type": directType, "tag": "direct"}
	bind4, bind6 := cfg.EgressBind, cfg.EgressBind6
	if bind4.Is6() && !bind6.IsValid() {
		bind6, bind4 = bind4, netip.Addr{}
	}
	ctx, cancel := newContext(egress.Sources{IPv4: bind4, IPv6: bind6})
	if bind4.IsValid() && bind4.Is4() {
		directOutbound["inet4_bind_address"] = bind4.String()
	}
	if bind6.IsValid() && bind6.Is6() {
		directOutbound["inet6_bind_address"] = bind6.String()
	}
	route := map[string]any{
		"rules": []map[string]any{
			{"network": []string{"udp"}, "outbound": "block"},
			{"ip_cidr": []string{target.Addr().String() + "/32"}, "port": []uint16{target.Port()}, "outbound": "direct"},
		},
		"final": "block",
	}
	if cfg.PublicEgress {
		directOutbound = map[string]any{"type": publicType, "tag": publicOutboundTag}
		route = map[string]any{"final": publicOutboundTag}
	}
	options := rawOptions{
		Log:       map[string]any{"disabled": true},
		Inbounds:  make([]map[string]any, 0, len(cfg.Inbounds)),
		Outbounds: []map[string]any{directOutbound, {"type": "block", "tag": "block"}},
		Route:     route,
	}
	for _, entry := range cfg.Inbounds {
		handler, ok := ProtocolHandlerFor(entry.Protocol)
		if !ok || entry.Security == "reality" && !RealitySupported ||
			!cfg.PublicEgress && (entry.Security == "reality" || entry.Protocol == "shadowtls" || entry.Options.MasqueradeType == "proxy") {
			cancel()
			return nil, ErrInvalid
		}
		members := active
		if !handler.UpdatesSupported() {
			members = static
		}
		inboundUsers := usersForInbound(members, entry)
		// Both require credentials at creation. The static user set is
		// part of specHashAt, so a later grant rebuilds the listener.
		if len(inboundUsers) == 0 && (entry.Protocol == "shadowtls" || entry.Protocol == "mieru") {
			continue
		}
		in, err := handler.BuildInbound(entry, inboundUsers)
		if err != nil {
			cancel()
			return nil, ErrInvalid
		}
		options.Inbounds = append(options.Inbounds, in)
	}
	raw, err := json.Marshal(options)
	if err != nil {
		cancel()
		return nil, ErrInvalid
	}
	parsed, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		return nil, ErrInvalid
	}
	instance, err := box.New(box.Options{Context: ctx, Options: parsed})
	if err != nil {
		cancel()
		return nil, ErrInvalid
	}
	tracker := NewTracker()
	tracker.sourceDenied = cfg.SourceDenied
	tracker.SetConnectionTable(cfg.Connections)
	tracker.SetAliases(userAliases(cfg))
	tracker.setActiveUsers(active)
	tracker.SetQuotaLimits(quotaLimits(cfg, grants, false))
	instance.Router().AppendTracker(tracker)
	meta := make(map[string]User, len(cfg.Users))
	for _, user := range cfg.Users {
		meta[user.Key] = user
	}
	r := &Runtime{
		box: instance, ctx: ctx, cancel: cancel, tracker: tracker, grants: grants, userMeta: meta, cfg: cfg,
		spec: specHashAt(cfg, target, now), target: target, active: active,
	}
	return r, nil
}

func New(cfg *Config, target netip.AddrPort, now time.Time) (*Runtime, error) {
	if cfg == nil || cfg.missingTLS || !target.IsValid() || target.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, ErrInvalid
	}
	r, err := compile(cfg, target, now, make(map[[16]byte]*limits.Quota))
	if err != nil {
		return nil, err
	}
	if err := r.box.Start(); err != nil {
		r.stopRunning()
		return nil, ErrInvalid
	}
	quotaLimits(cfg, r.grants, true)
	r.mu.Lock()
	r.refreshLocked(time.Now())
	r.mu.Unlock()
	return r, nil
}

func (r *Runtime) schedule(now time.Time) {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.closed || r.cfg == nil || !now.Before(r.cfg.Until) {
		return
	}
	next := r.cfg.nextTransition(now)
	delay := next.Sub(now)
	if delay <= 0 {
		delay = time.Millisecond
	}
	r.timer = time.AfterFunc(delay, r.refresh)
}

func (r *Runtime) refresh() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refreshLocked(time.Now())
}

func (r *Runtime) refreshLocked(now time.Time) {
	if r.closed || r.cfg == nil {
		return
	}
	if !now.Before(r.cfg.Until) {
		r.stopRunning()
		return
	}
	desired := activeUsers(r.cfg, now)
	if r.tracker == nil {
		return
	}
	r.tracker.setActiveUsers(desired)
	if err := r.updateUsersLocked(desired); err != nil {
		r.stopRunning()
		return
	}
	for key := range r.active {
		if next, ok := desired[key]; !ok || !r.active[key].same(next) {
			r.tracker.CloseUser(key)
		}
	}
	r.active = desired
	r.schedule(now)
}

func (r *Runtime) updateUsersLocked(desired map[string]activeUser) error {
	manager := service.FromContext[adapter.InboundManager](r.ctx)
	if manager == nil {
		return ErrInvalid
	}
	for _, entry := range r.cfg.Inbounds {
		handler, ok := ProtocolHandlerFor(entry.Protocol)
		if !ok {
			return ErrInvalid
		}
		if !handler.UpdatesSupported() {
			continue
		}
		if err := handler.UpdateUsers(manager, entry, usersForInbound(desired, entry)); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runtime) stopRunning() {
	if r.tracker != nil {
		r.tracker.shutdown()
	}
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if r.box != nil {
		_ = r.box.Close()
		r.box = nil
	}
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
	r.drainUsageLocked()
	r.tracker = nil
	r.active = map[string]activeUser{}
}

func (r *Runtime) Active(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.closed && r.box != nil && r.cfg != nil && now.Before(r.cfg.Until)
}

type UsageRecord struct {
	Principal   [16]byte
	Grant       [16]byte
	Credential  [16]byte
	Entitlement [16]byte
	Generation  uint64
	Upload      uint64
	Download    uint64
}

// TakeUsage returns deltas accumulated by the current runtime and resets its
// counters. Callers persist the resulting batch before acknowledging delivery.
func (r *Runtime) TakeUsage() []UsageRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drainUsageLocked()
	out := r.queuedUsage
	r.queuedUsage = nil
	return out
}

// Keep the original grant and credential even if the tracker disappears
// before the next metering tick or a disk write has to be retried.
func (r *Runtime) drainUsageLocked() {
	if r.tracker == nil {
		return
	}
	if r.userMeta == nil {
		r.userMeta = make(map[string]User)
	}
	if r.cfg != nil {
		for _, user := range r.cfg.Users {
			r.userMeta[user.Key] = user
		}
	}
	deltas := r.tracker.TakeUsage()
	for key, delta := range deltas {
		if delta[0] == 0 && delta[1] == 0 {
			continue
		}
		user, ok := r.userMeta[key]
		if !ok {
			continue
		}
		r.queuedUsage = append(r.queuedUsage, UsageRecord{
			Principal: user.Principal, Grant: user.Grant, Credential: user.Credential, Entitlement: user.Entitlement,
			Generation: user.Generation, Upload: delta[0], Download: delta[1],
		})
	}
}

func (r *Runtime) RestoreUsage(records []UsageRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queuedUsage = append(r.queuedUsage, records...)
}

func (r *Runtime) CloseDenied(denied func(netip.Addr) bool) int {
	r.mu.Lock()
	tracker := r.tracker
	r.mu.Unlock()
	if tracker == nil {
		return 0
	}
	return tracker.CloseDenied(denied)
}

func (r *Runtime) ActiveConnections() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tracker == nil {
		return 0
	}
	return r.tracker.ActiveConnections()
}

func (r *Runtime) QuotaRemaining() map[[16]byte]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[[16]byte]uint64, len(r.grants))
	for id, limit := range r.grants {
		out[id] = limit.Remaining()
	}
	return out
}

func (r *Runtime) Stats(key string) UserStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tracker == nil {
		return UserStats{}
	}
	return r.tracker.Stats(key)
}

func (r *Runtime) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	r.stopRunning()
}

// A lease extension does not change static authentication state. Never
// retain an expired session, a changed policy or a different quota owner.
func (r *Runtime) leaseOnly(next *Config, now time.Time) bool {
	old := r.cfg
	if old == nil || !now.Before(old.Until) || next.Until.Before(old.Until) ||
		len(old.Users) != len(next.Users) || len(old.Quotas) != len(next.Quotas) ||
		old.EgressRef != next.EgressRef || !reflect.DeepEqual(old.Revoked, next.Revoked) {
		return false
	}
	for i, user := range next.Users {
		previous := old.Users[i]
		if !now.Before(previous.Until) || user.Until.Before(previous.Until) ||
			previous.From.Before(old.Until) != user.From.Before(next.Until) {
			return false
		}
		// The publisher sets ValidFrom to its issue time minus clock skew.
		if !previous.From.After(now) && !user.From.After(now) {
			previous.From = user.From
		}
		previous.Until = user.Until
		if !reflect.DeepEqual(previous, user) {
			return false
		}
	}
	for i, grant := range next.Quotas {
		previous := old.Quotas[i]
		if previous.ID != grant.ID || previous.Principal != grant.Principal || previous.Entitlement != grant.Entitlement ||
			grant.ValidUntilMs < previous.ValidUntilMs || old.GrantLimits[grant.ID] != next.GrantLimits[grant.ID] {
			return false
		}
	}
	return true
}

func (r *Runtime) Apply(cfg *Config, target netip.AddrPort, now time.Time) ([]Change, error) {
	if cfg == nil || cfg.missingTLS || !target.IsValid() || target.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, ErrInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !now.Before(cfg.Until) {
		return nil, ErrInvalid
	}
	newSpec := specHashAt(cfg, target, now)
	if r.box != nil && newSpec == r.spec && r.leaseOnly(cfg, now) {
		r.tracker.SetQuotaLimits(quotaLimits(cfg, r.grants, true))
		r.cfg = cfg
		r.refreshLocked(now)
		if r.box == nil {
			return nil, ErrInvalid
		}
		return nil, nil
	}
	if r.box != nil && newSpec == r.spec && now.Before(r.cfg.Until) {
		desired := activeUsers(cfg, now)
		changes := r.diffChanges(desired)
		r.tracker.SetPolicies(nil, nil)
		for key := range r.active {
			if next, ok := desired[key]; !ok || !r.active[key].same(next) {
				r.tracker.finishUser(key)
			}
		}
		r.drainUsageLocked()
		r.tracker.SetAliases(userAliases(cfg))
		r.tracker.SetQuotaLimits(quotaLimits(cfg, r.grants, true))
		if err := r.updateUsersLocked(desired); err != nil {
			// A partially updated inbound set cannot serve as the old revision.
			r.stopRunning()
			return nil, err
		}
		r.tracker.setActiveUsers(desired)
		r.target = target
		r.active, r.cfg = desired, cfg
		r.schedule(now)
		return changes, nil
	}

	oldBox, oldCancel, oldTracker, oldCfg, oldSpec, oldActive, oldTarget := r.box, r.cancel, r.tracker, r.cfg, r.spec, r.active, r.target
	oldChanges := r.activeChanges(oldActive, oldTracker)
	next, err := compile(cfg, target, now, r.grants)
	if err != nil {
		return nil, err
	}
	// Stop the old listener before binding the replacement. If the new box
	// fails to start, rebuild the old configuration and keep serving it.
	if oldTracker != nil {
		oldTracker.shutdown()
	}
	if r.box != nil {
		_ = r.box.Close()
		if r.cancel != nil {
			r.cancel()
		}
	}
	r.drainUsageLocked()
	if err := next.box.Start(); err != nil {
		_ = next.box.Close()
		next.cancel()
		r.box, r.ctx, r.cancel, r.tracker, r.cfg, r.spec, r.active = nil, nil, nil, nil, nil, [32]byte{}, nil
		if oldBox != nil && oldCfg != nil {
			rolled, rollbackErr := compile(oldCfg, oldTarget, now, r.grants)
			if rollbackErr == nil && rolled.box.Start() == nil {
				r.box, r.ctx, r.cancel, r.tracker, r.cfg, r.spec, r.active = rolled.box, rolled.ctx, rolled.cancel, rolled.tracker, oldCfg, oldSpec, activeUsers(oldCfg, now)
				r.target = oldTarget
				r.schedule(now)
			} else {
				if rollbackErr == nil {
					_ = rolled.box.Close()
					rolled.cancel()
				}
				r.cfg = nil
			}
		}
		_ = oldCancel
		return nil, ErrInvalid
	}
	r.box, r.ctx, r.cancel, r.tracker, r.cfg, r.spec, r.active = next.box, next.ctx, next.cancel, next.tracker, cfg, newSpec, activeUsers(cfg, now)
	r.target = target
	if r.userMeta == nil {
		r.userMeta = make(map[string]User)
	}
	for _, user := range cfg.Users {
		r.userMeta[user.Key] = user
	}
	quotaLimits(cfg, r.grants, true)
	r.schedule(now)
	return oldChanges, nil
}

func (r *Runtime) activeChanges(old map[string]activeUser, tracker *Tracker) []Change {
	if tracker == nil {
		return nil
	}
	out := make([]Change, 0, len(old))
	keys := make([]string, 0, len(old))
	for key := range old {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entry := old[key]
		out = append(out, Change{Credential: entry.user.Credential, Generation: entry.user.Generation, Closed: int(tracker.Stats(key).Active)})
	}
	return out
}

func (r *Runtime) diffChanges(desired map[string]activeUser) []Change {
	keys := make([]string, 0, len(r.active))
	for key := range r.active {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []Change
	for _, key := range keys {
		old := r.active[key]
		now, ok := desired[key]
		if ok && old.same(now) {
			continue
		}
		closed := 0
		if r.tracker != nil {
			closed = int(r.tracker.Stats(key).Active)
		}
		out = append(out, Change{Credential: old.user.Credential, Generation: old.user.Generation, Closed: closed})
	}
	return out
}

// A fresh snapshot may predate unreported traffic. Never replenish a
// reservation when credentials rotate or listeners are rebuilt.
func quotaLimits(cfg *Config, grants map[[16]byte]*limits.Quota, install bool) map[string]*limits.Quota {
	if install && cfg.GrantLimits != nil {
		// The worker owns the monotonic ledger and the pending return set.
		// Keep only the grants still referenced by this runtime.
		for id := range grants {
			if cfg.GrantLimits[id] == nil {
				delete(grants, id)
			}
		}
	}
	for _, quota := range cfg.Quotas {
		units := quota.Units
		if floor, ok := cfg.QuotaFloors[quota.ID]; ok && floor < units {
			units = floor
		}
		if shared := cfg.GrantLimits[quota.ID]; shared != nil {
			grants[quota.ID] = shared
		} else if grants[quota.ID] == nil {
			grants[quota.ID] = limits.NewQuota(units)
		}
		if install {
			grants[quota.ID].Install(units, quota.ValidUntilMs)
		}
	}
	out := make(map[string]*limits.Quota, len(cfg.Users))
	for _, user := range cfg.Users {
		if limit := grants[user.Grant]; limit != nil {
			out[user.Key] = limit
		}
	}
	return out
}

// Restrict TCP and UDP before dialing and fence acquisitions racing this change.
func (t *Tracker) setActiveUsers(active map[string]activeUser) {
	policies := make(map[string]limits.Policy, len(active))
	accounts := make(map[string]string, len(active))
	for key, v := range active {
		policies[key] = v.user.Policy
		accounts[key] = hex.EncodeToString(v.user.Principal[:])
	}
	t.SetPolicies(policies, accounts)
}
