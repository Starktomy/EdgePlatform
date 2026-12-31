package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net"
	"net/netip"
	"time"

	"edge.local/platform/apps/proxy/internal/singbox"
	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/protobuf/proto"
)

// Keep credential material bound to its generation, even when an entitlement
// temporarily loses every endpoint. New group grants can then restore access
// without rotating the credentials in an already downloaded subscription.
type subscriptionScope struct {
	Revision    uint64            `json:"revision"`
	Credential  string            `json:"credential"`
	Entitlement string            `json:"entitlement"`
	Materials   map[string]string `json:"materials"`
}

func (s subscriptionScope) matches(u singbox.User) bool {
	return s.Credential == hex.EncodeToString(u.Credential[:]) && s.Entitlement == hex.EncodeToString(u.Entitlement[:])
}

func materialDigest(u singbox.User) string {
	sum := sha256.Sum256(u.Material)
	return hex.EncodeToString(sum[:])
}

func (w *Worker) checkSingboxVersion(next *singbox.Config) error {
	current := make(map[string]singbox.User)
	if w.config != nil && w.config.singbox != nil {
		for _, user := range w.config.singbox.Users {
			current[user.Key] = user
		}
	}
	seen := make(map[[16]byte]singbox.User)
	for _, user := range next.Users {
		if prior, ok := seen[user.Principal]; ok && (prior.Generation != user.Generation ||
			prior.Credential != user.Credential || prior.Entitlement != user.Entitlement ||
			prior.EntitlementRevision != user.EntitlementRevision) {
			return errStale
		}
		seen[user.Principal] = user
		principal := hex.EncodeToString(user.Principal[:])
		highest := w.sbGenerations[principal]
		scope := w.sbGrants[principal]
		if user.Generation < highest || user.EntitlementRevision < scope.Revision ||
			user.Generation <= w.sbRevocations[hex.EncodeToString(user.Credential[:])] {
			return errStale
		}
		if user.Generation > highest {
			continue
		}
		old, active := current[user.Key]
		if active && (old.Credential != user.Credential || old.Entitlement != user.Entitlement ||
			!bytes.Equal(old.Material, user.Material)) {
			return errStale
		}
		if scope.Revision != 0 {
			digest := scope.Materials[user.Protocol]
			if !scope.matches(user) || digest != "" && digest != materialDigest(user) {
				return errStale
			}
		}
		if user.EntitlementRevision > scope.Revision && (scope.Revision != 0 || active) {
			continue
		}
		// Expiry can shrink the endpoint set without a management action.
		// Expanding it or reintroducing a removed user requires a new grant.
		if !active {
			return errStale
		}
		for endpoint := range user.Endpoints {
			if _, ok := old.Endpoints[endpoint]; !ok {
				return errStale
			}
		}
	}
	return nil
}

func (w *Worker) nextScopes(users []singbox.User) map[string]subscriptionScope {
	scopes := make(map[string]subscriptionScope, len(w.sbGrants))
	maps.Copy(scopes, w.sbGrants)
	updated := make(map[string]bool)
	for _, user := range users {
		if user.EntitlementRevision == 0 {
			continue
		}
		id := hex.EncodeToString(user.Principal[:])
		scope := scopes[id]
		if !updated[id] {
			if user.Generation > w.sbGenerations[id] || scope.Materials == nil {
				scope = subscriptionScope{Credential: hex.EncodeToString(user.Credential[:]),
					Entitlement: hex.EncodeToString(user.Entitlement[:]), Materials: make(map[string]string)}
			} else {
				scope.Materials = maps.Clone(scope.Materials)
			}
			updated[id] = true
		}
		scope.Revision = user.EntitlementRevision
		scope.Materials[user.Protocol] = materialDigest(user)
		scopes[id] = scope
	}
	return scopes
}

func (w *Worker) singboxTarget() netip.AddrPort {
	if w.target.IsValid() {
		return w.target
	}
	return netip.AddrPortFrom(loopback, 1)
}

func (w *Worker) executeSingbox(ctx context.Context, req *local.ExecuteRequest, cfg *configuration, result *control.Result) (*control.Result, error) {
	i := req.GetInstruction()
	now := time.Now()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !now.Before(cfg.until) || now.Unix() >= i.ExecuteBeforeUnix {
		result.ErrorCode = "expired"
		return result, nil
	}
	var changes []singbox.Change
	// VMess and other inbounds without hot user updates would rebuild every
	// listener on Apply, even for the same instruction under a new epoch.
	replay := w.singbox != nil && w.singbox.Active(now) && w.config != nil &&
		w.config.egress == cfg.egress && proto.Equal(w.request.GetInstruction(), i)
	if w.singbox == nil {
		var oldForward *configuration
		if w.config != nil && w.config.singbox == nil {
			oldForward = w.config
			for _, listener := range w.listeners {
				_ = listener.Close()
			}
			for connection := range w.connections {
				connection.close()
				delete(w.connections, connection)
			}
			w.listeners = make(map[string]net.Listener)
		}
		target := w.singboxTarget()
		runtime, err := singbox.New(cfg.singbox, target, now)
		if err != nil {
			if oldForward != nil {
				if listeners, prepareErr := w.prepare(oldForward); prepareErr == nil {
					w.activate(oldForward, listeners)
				} else {
					w.config = nil
				}
			}
			result.ErrorCode = "singbox_failed"
			return result, nil
		}
		w.singbox = runtime
	} else if !replay {
		var err error
		target := w.singboxTarget()
		changes, err = w.singbox.Apply(cfg.singbox, target, now)
		if err != nil {
			// Apply can already have restored the previous listener set.
			// Preserve it when it still serves the last committed revision.
			if !w.singbox.Active(time.Now()) {
				w.singbox.Close()
				if w.captureUsageLocked(time.Now()) == nil {
					w.singbox = nil
				}
			}
			result.ErrorCode = "singbox_failed"
			return result, nil
		}
	}

	evidence := &access.AccessEvidence{AccessRevision: i.Desired.Revision, ActiveDigest: i.Desired.ContentSha256}
	for _, change := range changes {
		evidence.Changed = append(evidence.Changed, &access.CredentialResult{
			CredentialId: change.Credential[:], Generation: change.Generation,
			NewAdmissionsBlocked: true, Applied: true, ClosedConnections: uint64(change.Closed),
		})
	}
	verified := proto.Clone(result).(*control.Result)
	verified.State = control.ResultState_VERIFIED
	verified.Active = i.Desired
	verified.EvidenceSha256 = i.Desired.ContentSha256
	verified.Access = evidence

	scopes := w.nextScopes(cfg.singbox.Users)
	generations := maps.Clone(w.sbGenerations)
	if generations == nil {
		generations = make(map[string]uint64)
	}
	for _, user := range cfg.singbox.Users {
		key := hex.EncodeToString(user.Principal[:])
		if user.Generation > generations[key] {
			generations[key] = user.Generation
		}
	}
	revocations := maps.Clone(w.sbRevocations)
	if revocations == nil {
		revocations = make(map[string]uint64)
	}
	for credential, denied := range cfg.singbox.Revoked {
		if denied > revocations[credential] {
			revocations[credential] = denied
		}
	}

	rawReq, reqErr := proto.Marshal(req)
	rawResult, resultErr := proto.Marshal(verified)
	quotaErr := w.commitQuotasLocked(cfg, now)
	if reqErr != nil || resultErr != nil || quotaErr != nil || w.persist(checkpoint{
		Request: rawReq, Result: rawResult, Generations: w.generations,
		SingboxGenerations: generations, SingboxGrants: scopes, Revocations: revocations,
	}) != nil {
		if !replay {
			w.singbox.Close()
			if w.captureUsageLocked(time.Now()) == nil {
				w.singbox = nil
			}
		}
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	w.request, w.result, w.config = proto.Clone(req).(*local.ExecuteRequest), verified, cfg
	w.sbGenerations, w.sbRevocations, w.sbGrants = generations, revocations, scopes
	select {
	case w.changed <- struct{}{}:
	default:
	}
	return verified, nil
}
