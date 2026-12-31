package routing

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

type HostKernel interface {
	EnsureAddress(*artifact.HostAddress, bool) (bool, error)
	ReleaseAddress(*artifact.HostAddress) error
	CheckAddress(context.Context, *artifact.HostAddress) error
	CheckServiceTunnels([]*artifact.ServiceTunnel) error
}

type hostTransition struct {
	kernel         HostKernel
	before, after  []*artifact.HostAddress
	added, removed []*artifact.HostAddress
	unavailable    map[string]bool
}

func transition(k Kernel, old, next *artifact.RouterPlan) *hostTransition {
	kernel, _ := k.(HostKernel)
	return &hostTransition{kernel: kernel, before: old.GetHostAddresses(), after: next.GetHostAddresses()}
}
func sameBinding(a, b *artifact.HostAddress) bool {
	return a.Address == b.Address && a.Mode == b.Mode && a.Device == b.Device &&
		a.NextHop == b.NextHop && a.MaskBits == b.MaskBits
}
func (t *hostTransition) stage(ctx context.Context, recovery bool) error {
	if t.kernel == nil && len(t.before)+len(t.after) != 0 {
		return errors.New("host capability missing")
	}
	for _, a := range t.after {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.ExpiresUnix <= time.Now().Unix() {
			if recovery {
				continue
			}
			return errors.New("host authorization expired")
		}
		owned := false
		for _, old := range t.before {
			if a.Address != old.Address {
				continue
			}
			if !sameBinding(a, old) {
				return errors.New("remove previous binding in its own approved change")
			}
			owned = true
		}
		created, err := t.kernel.EnsureAddress(a, owned || recovery)
		if created && !owned {
			t.added = append(t.added, a)
		}
		if err != nil {
			return err
		}
		if err = t.kernel.CheckAddress(ctx, a); err != nil {
			if !recovery || ctx.Err() != nil {
				return err
			}
			// A service may start after the network worker. Restore the
			// address first, but hold its export until a probe succeeds.
			if t.unavailable == nil {
				t.unavailable = make(map[string]bool)
			}
			t.unavailable[a.Prefix] = true
		}
	}
	return nil
}

// Remove obsolete bindings only after the matching BIRD transition.
func (t *hostTransition) retire() error {
	for _, a := range t.before {
		if slices.ContainsFunc(t.after, func(next *artifact.HostAddress) bool { return sameBinding(a, next) }) {
			continue
		}
		if t.kernel == nil {
			return errors.New("missing host release support")
		}
		if err := t.kernel.ReleaseAddress(a); err != nil {
			return err
		}
		t.removed = append(t.removed, a)
	}
	return nil
}
func (t *hostTransition) restoreBindings() error {
	var err error
	for _, a := range t.removed {
		_, restoreErr := t.kernel.EnsureAddress(a, true)
		err = errors.Join(err, restoreErr)
	}
	return err
}

func (t *hostTransition) discardAdded() error {
	var err error
	for _, a := range t.added {
		err = errors.Join(err, t.kernel.ReleaseAddress(a))
	}
	return err
}

func checkHosts(ctx context.Context, k Kernel, p *artifact.RouterPlan) error {
	if !hostManaged(p) {
		return nil
	}
	kernel, ok := k.(HostKernel)
	if !ok || expiredHosts(p) {
		return errors.New("host network unavailable")
	}
	for _, a := range p.HostAddresses {
		if err := kernel.CheckAddress(ctx, a); err != nil {
			return err
		}
	}
	return kernel.CheckServiceTunnels(p.ServiceTunnels)
}

// Remove only expired authorizations from the exports. The local snapshot
// stays immutable and can be superseded by an approved renewal or removal.
func restrictExpired(cfg Config, p *artifact.RouterPlan) Config {
	return restrictExports(cfg, p, nil)
}

func restrictExports(cfg Config, p *artifact.RouterPlan, unavailable map[string]bool) Config {
	expired := map[string]bool{}
	for _, a := range p.GetHostAddresses() {
		if a.ExpiresUnix <= time.Now().Unix() || unavailable[a.Prefix] {
			expired[a.Prefix] = true
		}
	}
	if len(expired) == 0 {
		return cfg
	}
	for i := range cfg.Peers {
		cfg.Peers[i].Export = slices.DeleteFunc(cfg.Peers[i].Export, func(prefix netip.Prefix) bool { return expired[prefix.String()] })
	}
	return cfg
}

func (w *Worker) revokeExpired(ctx context.Context) error {
	if kernelOnly(w.plan) || !expiredHosts(w.plan) && len(w.unavailable) == 0 {
		return nil
	}
	// During recovery, recheck only the addresses whose services were
	// unavailable at boot. Never resume an expired origin.
	var pending map[string]bool
	if len(w.unavailable) != 0 {
		kernel, ok := w.kernel.(HostKernel)
		if !ok {
			return errors.New("host kernel unavailable")
		}
		pending = make(map[string]bool)
		for _, a := range w.plan.HostAddresses {
			if w.unavailable[a.Prefix] && a.ExpiresUnix > time.Now().Unix() && kernel.CheckAddress(ctx, a) != nil {
				pending[a.Prefix] = true
			}
		}
	}
	cfg, _, err := Compile(w.plan)
	if err != nil {
		return err
	}
	rendered, err := w.speaker.render(restrictExports(cfg, w.plan, pending))
	if err != nil {
		return err
	}
	if matchesConfiguration(w.speaker.ConfigPath, sha256.Sum256(rendered)) {
		w.unavailable = pending
		return nil
	}
	if err = w.speaker.Activate(ctx, rendered); err != nil {
		return err
	}
	w.expectedConfig = sha256.Sum256(rendered)
	w.unavailable = pending
	w.health = nil
	return nil
}
