// Package worker implements the authenticated forward proxy and embedded sing-box runtime.
package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"edge.local/platform/apps/proxy/internal/singbox"
	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"edge.local/platform/contracts/release"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Worker struct {
	security atomic.Pointer[denySnapshot]
	local.UnimplementedWorkloadServer
	dir           string
	target        netip.AddrPort
	public        bool
	lock          *os.File
	mu            sync.Mutex
	stopped       bool
	hashing       chan struct{}
	changed       chan struct{}
	connections   map[*connection]struct{}
	listeners     map[string]net.Listener
	config        *configuration
	settings      *settings
	request       *local.ExecuteRequest
	result        *control.Result
	generations   map[string]uint64
	singbox       *singbox.Runtime
	sbGenerations map[string]uint64
	sbGrants      map[string]subscriptionScope
	sbRevocations map[string]uint64
	usage         *usageStore
	quotaLedger   *quotaLedger
	quotas        map[[16]byte]*limits.Quota
	returns       map[[16]byte]quotaGrantPlan
	limitTable    *limits.Table
	leases        *leaseClient
}

func (w *Worker) stopLocked() {
	w.stopped = true
	for _, l := range w.listeners {
		l.Close()
	}
	for c := range w.connections {
		c.close()
	}
	if w.singbox != nil {
		w.singbox.Close()
	}
}

func (w *Worker) Close() {
	if err := w.Shutdown(); err != nil {
		log.Print("proxy shutdown: unable to persist final usage")
	}
}

// Shutdown retains the state lock and unsaved counters on error for retry.
func (w *Worker) Shutdown() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil {
		return nil
	}
	for _, q := range w.quotas {
		q.Drain()
	}
	w.stopLocked()
	for _, q := range w.quotas {
		q.WaitDrained()
	}
	if err := w.captureUsageLocked(time.Now()); err != nil {
		return err
	}
	w.singbox = nil
	if w.leases != nil {
		w.leases.Close()
	}
	err := w.lock.Close()
	w.lock = nil
	return err
}

func (w *Worker) protocol(l net.Listener) string {
	if w.config == nil || w.listeners[l.Addr().String()] != l {
		return ""
	}
	return w.config.ports[l.Addr().String()]
}

func (w *Worker) discard(listeners map[string]net.Listener) {
	for addr, l := range listeners {
		if l != w.listeners[addr] {
			l.Close()
		}
	}
}

func (w *Worker) prepare(cfg *configuration) (map[string]net.Listener, error) {
	next := make(map[string]net.Listener)
	for addr := range cfg.ports {
		if l := w.listeners[addr]; l != nil {
			next[addr] = l
			continue
		}
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			w.discard(next)
			return nil, err
		}
		next[addr] = l
	}
	return next, nil
}

func (w *Worker) keep(c *connection, cfg *configuration, now time.Time) bool {
	if c.account == nil {
		return false
	}
	a := cfg.byPrincipal[c.account.principal]
	return c.account.valid(now) && c.account.same(a) && c.account.policy.Equal(a.policy) && w.config.egress == cfg.egress && c.account.grant == a.grant && a.valid(now) &&
		cfg.ports[c.listener.Addr().String()] == w.protocol(c.listener)
}

func (w *Worker) activate(cfg *configuration, listeners map[string]net.Listener) {
	for c := range w.connections {
		if w.keep(c, cfg, time.Now()) {
			c.account = cfg.byPrincipal[c.account.principal]
			w.setExpiry(c, c.account)
		} else {
			c.close()
			delete(w.connections, c)
		}
	}
	for addr, l := range w.listeners {
		if listeners[addr] != l {
			l.Close()
		}
	}
	for addr, l := range listeners {
		if l != w.listeners[addr] {
			go w.accept(l)
		}
	}
	w.config, w.listeners = cfg, listeners
}

func (w *Worker) Describe(context.Context, *local.DescribeRequest) (*local.Capabilities, error) {
	features := []string{"http", "socks5", "tcp", "disconnect", "singbox_v1"}
	schemas := []uint32{1}
	if singbox.ExtendedBuild {
		features = append(features, policy.SingBox114Capability)
		schemas = append(schemas, policy.SingBox114Schema)
	}
	buildID := build.ID
	if w.public {
		features = append(features, "public_egress", "ipv6")
		buildID = "forward-public-v1"
	} else {
		features = append(features, "loopback_only")
	}
	features = append(features, singbox.SupportedProtocols()...)
	return &local.Capabilities{Module: control.Module_PROXY, BuildId: buildID + "/" + release.Version, SchemaVersions: schemas, Features: features}, nil
}

func (w *Worker) Status(_ context.Context, q *local.StatusRequest) (*local.StatusResponse, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	health := &control.Health{}
	resp := &local.StatusResponse{Health: health}
	if w.result == nil {
		return resp, nil
	}
	if q.GetTarget() != nil && !proto.Equal(w.result.Active.Target, q.Target) {
		return nil, status.Error(codes.NotFound, "unknown assignment")
	}
	health.Active = w.result.Active
	resp.EntitlementRevision = w.result.Active.Revision
	resp.RecoveryResults = []*control.Result{w.result}
	for c := range w.connections {
		if c.account != nil {
			resp.ActiveConnections++
		}
	}
	if w.config != nil && w.config.singbox != nil {
		health.Ready = !w.stopped && w.singbox != nil && w.singbox.Active(time.Now())
		if w.config.singbox.MissingTLS() {
			health.ReasonCode = "tls_material_unavailable"
		}
		if w.singbox != nil {
			resp.ActiveConnections += uint64(w.singbox.ActiveConnections())
		}
	} else {
		health.Ready = !w.stopped && w.config != nil && time.Now().Before(w.config.until) && len(w.listeners) == 2
		if !w.stopped && w.config != nil && time.Now().Before(w.config.until) && len(w.listeners) != 2 {
			health.ReasonCode = "listener_unavailable"
		}
	}
	if w.usage != nil && w.usage.blocked.Load() {
		health.Ready = false
		health.ReasonCode = "usage_backlog"
	}
	return resp, nil
}

func (w *Worker) Probe(ctx context.Context, q *local.ProbeRequest) (*local.ProbeResult, error) {
	state, err := w.Status(ctx, &local.StatusRequest{Target: q.GetExpected().GetTarget()})
	if err != nil {
		return nil, err
	}
	if !proto.Equal(state.Health.Active, q.GetExpected()) {
		state.Health.Ready = false
	}
	state.Health.LastProbeUnixMs = time.Now().UnixMilli()
	return &local.ProbeResult{Health: state.Health, EntitlementRevision: state.EntitlementRevision, EvidenceSha256: state.Health.Active.GetContentSha256()}, nil
}

// Full snapshots can skip revisions. Forward logins need a new generation
// after removal. Subscription group grants have a separate revision.
func (w *Worker) checkVersion(req *local.ExecuteRequest, cfg *configuration) error {
	if cfg.singbox != nil {
		if err := w.checkSingboxVersion(cfg.singbox); err != nil {
			return err
		}
	}
	if w.request == nil {
		return nil
	}
	old, next := w.request.Instruction, req.Instruction
	if !proto.Equal(old.Desired.Target, next.Desired.Target) || next.Desired.Revision < old.Desired.Revision ||
		req.SessionEpoch < w.request.SessionEpoch || next.CoordinatorEpoch < old.CoordinatorEpoch {
		return errStale
	}
	if next.Desired.Revision == old.Desired.Revision {
		if !proto.Equal(next.Desired, old.Desired) || !bytes.Equal(old.ArtifactSha256, next.ArtifactSha256) {
			return errStale
		}
	} else if bytes.Equal(old.OperationId, next.OperationId) {
		return errStale
	}
	for id, a := range cfg.byPrincipal {
		highest := w.generations[id]
		if a.generation < highest || a.generation == highest && !a.sameIdentity(w.config.byPrincipal[id]) {
			return errStale
		}
	}
	return nil
}

func (w *Worker) Execute(ctx context.Context, req *local.ExecuteRequest) (*control.Result, error) {
	i := req.GetInstruction()
	result := &control.Result{ReceiptId: make([]byte, 16), Requested: i.GetDesired(), OperationId: i.GetOperationId(),
		ExecutedUnderEpoch: req.GetSessionEpoch(), CoordinatorEpoch: i.GetCoordinatorEpoch(), State: control.ResultState_FAILED}
	rand.Read(result.ReceiptId)
	w.mu.Lock()
	defer w.mu.Unlock()
	result.Active = w.result.GetActive()
	if w.stopped {
		result.ErrorCode = "worker_stopped"
		return result, nil
	}
	cfg, err := w.load(req, false)
	if err == nil {
		err = w.checkVersion(req, cfg)
	}
	if err != nil {
		switch {
		case errors.Is(err, errStale):
			result.ErrorCode = "stale_revision"
		case errors.Is(err, errExpired):
			result.ErrorCode = "expired"
		default:
			result.ErrorCode = "invalid_artifact"
		}
		return result, nil
	}
	if proto.Equal(req, w.request) && (cfg.singbox != nil && w.singbox != nil && w.singbox.Active(time.Now()) ||
		cfg.singbox == nil && len(w.listeners) == len(cfg.ports)) {
		return w.result, nil
	}
	if err = w.captureUsageLocked(time.Now()); err != nil {
		result.ErrorCode = "usage_persist_failed"
		return result, nil
	}
	if cfg.singbox != nil {
		return w.executeSingbox(ctx, req, cfg, result)
	}
	if w.singbox != nil {
		w.singbox.Close()
		if err = w.captureUsageLocked(time.Now()); err != nil {
			result.ErrorCode = "usage_persist_failed"
			return result, nil
		}
		w.singbox = nil
	}
	next, err := w.prepare(cfg)
	if err != nil {
		result.ErrorCode = "listen_failed"
		return result, nil
	}
	if err := ctx.Err(); err != nil {
		w.discard(next)
		return nil, err
	}
	now := time.Now()
	if !now.Before(cfg.until) || now.Unix() >= i.ExecuteBeforeUnix {
		w.discard(next)
		result.ErrorCode = "expired"
		return result, nil
	}
	generations := maps.Clone(w.generations)
	for id, a := range cfg.byPrincipal {
		generations[id] = a.generation
	}
	evidence := &access.AccessEvidence{AccessRevision: i.Desired.Revision, ActiveDigest: i.Desired.ContentSha256}
	if w.config != nil {
		for id, a := range w.config.byPrincipal {
			if b := cfg.byPrincipal[id]; a.same(b) && a.policy.Equal(b.policy) && w.config.egress == cfg.egress && a.grant == b.grant && b.valid(now) {
				continue
			}
			change := &access.CredentialResult{CredentialId: a.credential, Generation: a.generation, NewAdmissionsBlocked: true, Applied: true}
			for c := range w.connections {
				if c.account == a {
					change.ClosedConnections++
				}
			}
			evidence.Changed = append(evidence.Changed, change)
		}
	}
	verified := proto.Clone(result).(*control.Result)
	verified.State = control.ResultState_VERIFIED
	verified.Active = i.Desired
	verified.EvidenceSha256 = i.Desired.ContentSha256
	verified.Access = evidence
	if err = w.commitQuotasLocked(cfg, now); err != nil {
		w.discard(next)
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	rawReq, reqErr := proto.Marshal(req)
	rawResult, resultErr := proto.Marshal(verified)
	if reqErr != nil || resultErr != nil || w.persist(checkpoint{Request: rawReq, Result: rawResult, Generations: generations,
		SingboxGenerations: w.sbGenerations, SingboxGrants: w.sbGrants, Revocations: w.sbRevocations}) != nil {
		w.discard(next)
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	// A reconnect replays the same instruction under a new session epoch.
	// Persist its new receipt without interrupting authentication waiting on
	// that very session. A real configuration change still fences all logins.
	replay := w.config != nil && w.config.singbox == nil && w.config.egress == cfg.egress &&
		proto.Equal(w.request.GetInstruction(), i) && maps.Equal(w.listeners, next)
	w.request, w.result, w.generations = proto.Clone(req).(*local.ExecuteRequest), verified, generations
	if !replay {
		w.activate(cfg, next)
	}
	select {
	case w.changed <- struct{}{}:
	default:
	}
	return verified, nil
}
