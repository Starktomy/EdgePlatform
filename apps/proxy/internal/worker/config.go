package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"

	"edge.local/platform/apps/proxy/internal/egress"
	"edge.local/platform/apps/proxy/internal/engine"
	"edge.local/platform/apps/proxy/internal/limits"
	"edge.local/platform/apps/proxy/internal/singbox"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"edge.local/platform/contracts/policy"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/protobuf/proto"
)

var (
	errInvalid = errors.New("invalid proxy snapshot")
	errExpired = errors.New("expired proxy snapshot")
	errStale   = errors.New("stale proxy snapshot")
	loopback   = netip.MustParseAddr("127.0.0.1")
	build      = engine.Build{ID: "forward-local-v1", Handler: policy.Forward, Profiles: []engine.Profile{
		{Protocol: "http", Transport: "tcp", Security: "none", RequireDisconnect: true},
		{Protocol: "socks5", Transport: "tcp", Security: "none", RequireDisconnect: true},
	}}
)

type account struct {
	user, principal string
	principalBytes  [16]byte
	credential      []byte
	entitlement     [16]byte
	grant           [16]byte
	generation      uint64
	quota           *limits.Quota
	policyID        [16]byte
	policy          limits.Policy
	verifier        []byte
	from, until     time.Time
}

func (a *account) valid(now time.Time) bool { return !now.Before(a.from) && now.Before(a.until) }

func (a *account) same(b *account) bool {
	return a.sameIdentity(b) && b != nil && a.policyID == b.policyID
}

// Access policies can change without rotating an account credential. Compare
// only the authenticated identity here; policy equality still decides whether
// existing connections must be closed after admission.
func (a *account) sameIdentity(b *account) bool {
	return b != nil && b.user == a.user && b.principal == a.principal && b.generation == a.generation &&
		bytes.Equal(a.credential, b.credential) && bytes.Equal(a.verifier, b.verifier)
}

type configuration struct {
	ports       map[string]string
	endpoints   map[string][16]byte
	users       map[string]*account
	byPrincipal map[string]*account
	singbox     *singbox.Config
	egress      egress.Sources
	quotaPlans  []quotaGrantPlan
	quotas      map[[16]byte]*limits.Quota
	until       time.Time
}

func (w *Worker) load(r *local.ExecuteRequest, restore bool) (*configuration, error) {
	i := r.GetInstruction()
	v := i.GetDesired()
	t := v.GetTarget()
	if r.GetSchemaVersion() != 1 || r.GetSessionEpoch() == 0 || i.GetPhase() != control.Phase_APPLY ||
		!i.FullSnapshot || i.Routing != nil || i.CoordinatorEpoch == 0 ||
		len(i.OperationId) != 16 || len(i.JobId) != 16 || len(i.ArtifactId) != 16 ||
		t.GetModule() != control.Module_PROXY || len(t.ResourceId) != 16 || !bytes.Equal(t.ResourceId, t.AssignmentId) ||
		v.Revision == 0 || i.BaseRevision != 0 || len(r.LocalHandle) != 32 || !bytes.Equal(i.ArtifactSha256, r.LocalHandle) {
		return nil, errInvalid
	}
	if !restore && i.ExecuteBeforeUnix <= time.Now().Unix() {
		return nil, errExpired
	}
	raw, err := readPrivate(w.dir, "artifacts/"+hex.EncodeToString(r.LocalHandle))
	if err != nil {
		return nil, errInvalid
	}
	digest := sha256.Sum256(raw)
	m := new(artifact.Manifest)
	if !bytes.Equal(digest[:], r.LocalHandle) || proto.Unmarshal(raw, m) != nil || (m.SchemaVersion != 1 && !(m.SchemaVersion == policy.SingBox114Schema && singbox.ExtendedBuild && singbox.Handles(m.GetProxy()))) ||
		!bytes.Equal(m.MachineId, t.ResourceId) || !proto.Equal(m.Desired, v) {
		return nil, errInvalid
	}
	p := m.GetProxy()
	if p == nil || len(p.Inbounds) == 0 || len(p.Inbounds) > singbox.MaxInbounds ||
		len(p.EgressPolicyRef) != 0 && len(p.EgressPolicyRef) != 16 {
		return nil, errInvalid
	}
	plan, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	hash := sha256.Sum256(plan)
	if err != nil || !bytes.Equal(hash[:], v.ContentSha256) {
		return nil, errInvalid
	}
	sources, err := w.settings.planSources(p, w.public)
	if err != nil {
		return nil, errInvalid
	}
	if !w.public {
		if _, ok := sources.ForTarget(w.target.Addr()); !ok {
			return nil, errInvalid
		}
	}
	if singbox.Handles(p) {
		target := w.singboxTarget()
		parse := singbox.ParseConfig
		if restore {
			parse = singbox.ParseCheckpoint
		}
		cfg, err := parse(p, t.ResourceId, v.Revision, m.ExpiresAtMs,
			time.Unix(i.ExecuteBeforeUnix, 0), w.dir, target, time.Now())
		if err != nil {
			return nil, errInvalid
		}
		if !restore && !time.Now().Before(cfg.Until) {
			return nil, errExpired
		}
		plans, err := w.quotaLedger.prepare(p.Access.Grants, restore)
		if err != nil {
			return nil, err
		}

		cfg.EgressBind = sources.IPv4
		cfg.EgressBind6 = sources.IPv6
		cfg.PublicEgress = w.public
		cfg.GrantLimits = make(map[[16]byte]*limits.Quota, len(plans))
		for _, plan := range plans {
			cfg.GrantLimits[plan.id] = w.stagedQuotaLocked(plan)
		}
		embeddedPolicies, err := signedPolicies(p.Access.Upsert)
		if err != nil {
			return nil, errInvalid
		}
		for index := range cfg.Users {
			policyID := cfg.Users[index].PolicyID
			policy := embeddedPolicies[policyID]
			u := &cfg.Users[index]
			policy.Binding = limits.Binding{Assignment: [16]byte(t.AssignmentId), Policy: policyID, Grant: u.Grant, Generation: u.Generation}
			u.Policy = policy
		}
		cfg.Connections = w.limitTable
		cfg.SourceDenied = w.sourceDenied
		return &configuration{singbox: cfg, egress: sources, quotaPlans: plans, quotas: cfg.GrantLimits, until: cfg.Until}, nil
	}
	if len(p.Inbounds) != 2 {
		return nil, errInvalid
	}
	a := p.Access
	if a == nil || !a.FullSnapshot || a.Revision != v.Revision || !bytes.Equal(a.AssignmentId, t.AssignmentId) ||
		a.BaseRevision != 0 || len(a.Revoke) != 0 || len(a.Grants) > policy.MaxForwardAccounts ||
		len(a.Upsert) > policy.MaxForwardAccounts {
		return nil, errInvalid
	}
	cfg := &configuration{endpoints: make(map[string][16]byte), ports: make(map[string]string), users: make(map[string]*account), byPrincipal: make(map[string]*account),
		egress: sources, quotas: make(map[[16]byte]*limits.Quota),
		until: time.UnixMilli(min(m.ExpiresAtMs, a.ExpiresAtMs))}
	if !restore && !time.Now().Before(cfg.until) {
		return nil, errExpired
	}
	endpoints := make(map[string]bool)
	protocols := make(map[string]bool)
	for _, in := range p.Inbounds {
		l := in.GetListener()
		if l == nil || l.Transport != artifact.Listener_TCP || l.Ipv6Only || !bytes.Equal(l.Address, loopback.AsSlice()) ||
			l.Port == 0 || l.Port > 65535 || len(in.EndpointId) != 16 || endpoints[string(in.EndpointId)] ||
			!bytes.Equal(in.RealmId, m.MachineId) || protocols[in.Protocol] || len(in.SealedCertificateRef) != 0 {
			return nil, errInvalid
		}
		profile := engine.Profile{Protocol: in.Protocol, Transport: in.LinkTransport, Security: in.SecurityMode, Flow: in.FlowKey,
			UDP: in.Udp, RequireAccounting: in.RequireAccounting, RequireDisconnect: in.RequireDisconnect}
		if _, err := engine.Select(profile, []engine.Build{build}); err != nil {
			return nil, errInvalid
		}
		addr := netip.AddrPortFrom(loopback, uint16(l.Port))
		if w.target == addr || cfg.ports[addr.String()] != "" {
			return nil, errInvalid
		}
		cfg.ports[addr.String()] = in.Protocol
		cfg.endpoints[in.Protocol] = [16]byte(in.EndpointId)
		endpoints[string(in.EndpointId)] = true
		protocols[in.Protocol] = true
	}
	wildcard := make(map[string]*limits.Quota)
	specific := make(map[string]*limits.Quota)
	wildcardGrant := make(map[string][]byte)
	specificGrant := make(map[string][]byte)
	expiries := map[[16]byte]time.Time{}
	for _, grant := range a.Grants {
		if grant == nil || len(grant.Id) != 16 || len(grant.EntitlementId) != 16 ||
			len(grant.PeriodId) != 16 || grant.ReservedUnits == 0 ||
			grant.ValidUntilMs <= 0 || !restore && grant.ValidUntilMs <= time.Now().UnixMilli() || grant.PolicyRevision == 0 ||
			len(grant.PrincipalId) != 0 && len(grant.PrincipalId) != 16 {
			return nil, errInvalid
		}
		grantID := [16]byte(grant.Id)
		if grantID == ([16]byte{}) {
			return nil, errInvalid
		}
		expiries[grantID] = time.UnixMilli(grant.ValidUntilMs)
		if len(grant.PrincipalId) == 0 {
			wildcardGrant[string(grant.EntitlementId)] = grant.Id
		} else {
			key := string(grant.EntitlementId) + string(grant.PrincipalId)
			specificGrant[key] = grant.Id
		}
	}
	plans, err := w.quotaLedger.prepare(a.Grants, restore)
	if err != nil {
		return nil, err
	}

	cfg.quotaPlans = plans
	quotaByID := make(map[[16]byte]*limits.Quota, len(plans))
	for _, plan := range plans {
		quotaByID[plan.id] = w.stagedQuotaLocked(plan)
		cfg.quotas[plan.id] = quotaByID[plan.id]
	}
	for _, grant := range a.Grants {
		grantID := [16]byte(grant.Id)
		if len(grant.PrincipalId) == 0 {
			wildcard[string(grant.EntitlementId)] = quotaByID[grantID]
		} else {
			specific[string(grant.EntitlementId)+string(grant.PrincipalId)] = quotaByID[grantID]
		}
	}
	used := make(map[string]bool)
	embeddedPolicies, err := signedPolicies(a.Upsert)
	if err != nil {
		return nil, errInvalid
	}
	for _, b := range a.Upsert {
		login := b.GetLogin()
		if login == nil || len(b.CredentialId) != 16 || !bytes.Equal(b.PrincipalId, b.CredentialId) || len(b.EntitlementId) != 16 ||
			!bytes.Equal(b.RealmId, m.MachineId) || b.Generation == 0 || used[string(b.CredentialId)] ||
			len(b.EndpointIds) != 2 || !endpoints[string(b.EndpointIds[0])] || !endpoints[string(b.EndpointIds[1])] ||
			bytes.Equal(b.EndpointIds[0], b.EndpointIds[1]) || b.ValidUntilMs <= b.ValidFromMs ||
			len(login.AllowedProtocols) != 2 || login.AllowedProtocols[0] != "http" || login.AllowedProtocols[1] != "socks5" ||
			!protocols[login.AllowedProtocols[0]] || !protocols[login.AllowedProtocols[1]] || login.Username == "" || len(login.Username) > 255 ||
			len(b.AccessPolicyId) != 0 && len(b.AccessPolicyId) != 16 ||
			strings.ContainsAny(login.Username, ":\r\n\x00") {
			return nil, errInvalid
		}
		verifier := login.GetSealedVerifier()
		if cost, err := bcrypt.Cost(verifier); err != nil || cost != bcrypt.DefaultCost || len(verifier) != 60 {
			return nil, errInvalid
		}
		var policyID [16]byte
		copy(policyID[:], b.AccessPolicyId)
		policy := embeddedPolicies[policyID]
		u := &account{user: login.Username, principal: hex.EncodeToString(b.PrincipalId),
			credential: b.CredentialId, generation: b.Generation, verifier: verifier,
			policyID: policyID, policy: policy,
			from: time.UnixMilli(b.ValidFromMs), until: time.UnixMilli(b.ValidUntilMs)}
		copy(u.principalBytes[:], b.PrincipalId)
		copy(u.entitlement[:], b.EntitlementId)
		key := string(b.EntitlementId) + string(b.PrincipalId)
		u.quota = specific[key]
		copy(u.grant[:], specificGrant[key])
		if u.quota == nil {
			u.quota = wildcard[string(b.EntitlementId)]
			copy(u.grant[:], wildcardGrant[string(b.EntitlementId)])
		}
		if u.quota == nil {
			continue
		}
		u.policy.Binding = limits.Binding{Assignment: [16]byte(t.AssignmentId), Policy: policyID, Grant: u.grant, Generation: u.generation}
		if expires := expiries[u.grant]; expires.Before(u.until) {
			u.until = expires
		}
		if cfg.until.Before(u.until) {
			u.until = cfg.until
		}
		if cfg.users[u.user] != nil || cfg.byPrincipal[u.principal] != nil {
			return nil, errInvalid
		}
		cfg.users[u.user], cfg.byPrincipal[u.principal] = u, u
		used[string(u.credential)] = true
	}
	return cfg, nil
}
