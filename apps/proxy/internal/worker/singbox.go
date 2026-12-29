package worker

import (
	"bytes"
	"context"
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

func sameSingboxUser(a, b singbox.User) bool {
	if a.Principal != b.Principal || a.Credential != b.Credential || a.Generation != b.Generation ||
		!bytes.Equal(a.Material, b.Material) || len(a.Endpoints) != len(b.Endpoints) {
		return false
	}
	for key := range a.Endpoints {
		if _, ok := b.Endpoints[key]; !ok {
			return false
		}
	}
	return true
}

func (w *Worker) checkSingboxVersion(next *singbox.Config) error {
	for _, user := range next.Users {
		principal := hex.EncodeToString(user.Principal[:])
		highest := w.sbGenerations[principal]
		if user.Generation < highest {
			return errStale
		}
		if user.Generation == highest {
			var current *singbox.User
			if w.config != nil && w.config.singbox != nil {
				for i := range w.config.singbox.Users {
					entry := &w.config.singbox.Users[i]
					if entry.Key == user.Key {
						current = entry
						break
					}
				}
			}
			if current == nil || !sameSingboxUser(*current, user) {
				return errStale
			}
		}
	}
	for credential, denied := range w.sbRevocations {
		for _, user := range next.Users {
			if hex.EncodeToString(user.Credential[:]) == credential && user.Generation <= denied {
				return errStale
			}
		}
	}
	return nil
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
		target := w.target
		if !target.IsValid() {
			target = netip.MustParseAddrPort("127.0.0.1:1")
		}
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
	} else {
		var err error
		target := w.target
		if !target.IsValid() {
			target = netip.MustParseAddrPort("127.0.0.1:1")
		}
		changes, err = w.singbox.Apply(cfg.singbox, target, now)
		if err != nil {
			// Apply can already have restored the previous listener set.
			// Preserve it when it still serves the last committed revision.
			if !w.singbox.Active(time.Now()) {
				w.singbox.Close()
				w.singbox = nil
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
	quotaErr := w.commitSingboxQuotasLocked(cfg, now)
	if reqErr != nil || resultErr != nil || quotaErr != nil || w.persist(checkpoint{
		Request: rawReq, Result: rawResult, Generations: w.generations,
		SingboxGenerations: generations, Revocations: revocations,
	}) != nil {
		w.singbox.Close()
		w.singbox = nil
		result.ErrorCode = "persist_failed"
		return result, nil
	}
	w.request, w.result, w.config = proto.Clone(req).(*local.ExecuteRequest), verified, cfg
	w.sbGenerations, w.sbRevocations = generations, revocations
	select {
	case w.changed <- struct{}{}:
	default:
	}
	return verified, nil
}
