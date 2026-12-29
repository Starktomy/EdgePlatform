package httpapi

import (
	"slices"
	"time"

	"edge.local/platform/apps/api/internal/cdn"
	"edge.local/platform/apps/api/internal/routing"
)

func networkStaff(fn operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "network") && !slices.Contains(r.principal.Roles, "superadmin") {
			return nil, forbidden
		}
		return fn(r)
	}
}

func (s *server) bgpApprovalPolicy(r *request) (any, error) {
	policy, err := s.Routing.ApprovalPolicy(r.Context(), r.principal.ID)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(policy.Revision))
	}
	return policy, err
}

func (s *server) bgpSetApprovalPolicy(r *request) (any, error) {
	if !slices.Contains(r.principal.Roles, "superadmin") {
		return nil, forbidden
	}
	revision, err := requiredRevision(r, routing.ErrPolicyRevision)
	if err != nil {
		return nil, err
	}
	var body struct {
		Required *bool `json:"required"`
	}
	if err = decode(r, &body); err != nil {
		return nil, err
	}
	if body.Required == nil {
		return nil, invalid
	}
	policy, err := s.Routing.SetApprovalPolicy(routing.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), revision, *body.Required)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(policy.Revision))
	}
	return policy, err
}

func (s *server) bgpPeers(r *request) (any, error) {
	items, err := s.Routing.ListPeers(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) bgpMachines(r *request) (any, error) {
	items, err := s.Routing.ListRouterMachines(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": items}, nil
}

func (s *server) bgpRoutes(r *request) (any, error) {
	items, err := s.Routing.Routes(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (s *server) bgpTopology(r *request) (any, error) {
	items, err := s.Routing.ListTopology(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"links": items}, nil
}

func (s *server) bgpPreviewFabric(r *request) (any, error) {
	var input routing.FabricRequest
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	return s.Routing.PreviewFabric(r.Context(), r.principal.ID, input)
}

func (s *server) bgpChanges(r *request) (any, error) {
	items, err := s.Routing.ListChanges(r.Context(), r.principal.ID, r.URL.Query().Get("machine"))
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) bgpCreateChange(r *request) (any, error) {
	var body struct {
		MachineID        string         `json:"machine_id"`
		Config           routing.Config `json:"config"`
		ExpiresInSeconds uint32         `json:"expires_in_seconds"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	ttl := 24 * time.Hour
	if body.ExpiresInSeconds != 0 {
		ttl = time.Duration(body.ExpiresInSeconds) * time.Second
	}
	return s.Routing.CreateChange(routing.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), body.MachineID, body.Config, ttl)
}

func (s *server) bgpPreview(r *request) (any, error) {
	var body struct {
		BaseRevision string `json:"base_revision"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Routing.PreviewChange(r.Context(), r.principal.ID, r.PathValue("change"), body.BaseRevision)
}

func (s *server) bgpApproveChange(r *request) (any, error) {
	var body struct {
		Digest   string `json:"digest"`
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Routing.ApproveChange(routing.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("change"), body.Digest, body.Decision, body.Reason)
}

func (s *server) bgpPublishRelease(r *request) (any, error) {
	var body struct {
		Digest           string            `json:"digest"`
		ExpiresInSeconds uint32            `json:"expires_in_seconds"`
		PeerDigests      map[string]string `json:"peer_digests"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	ctx := routing.WithRequestID(r.Context(), r.requestID)
	if len(body.PeerDigests) > 0 {
		ttl := 5 * time.Minute
		if body.ExpiresInSeconds != 0 {
			ttl = time.Duration(body.ExpiresInSeconds) * time.Second
		}
		return s.Routing.PublishLinkedRelease(ctx, r.principal.ID, r.Header.Get("Idempotency-Key"),
			r.PathValue("change"), body.Digest, body.PeerDigests, ttl)
	}
	return s.Routing.PublishRelease(ctx, r.principal.ID, r.Header.Get("Idempotency-Key"),
		r.PathValue("change"), routing.ReleaseInput{Digest: body.Digest, ExpiresInSeconds: body.ExpiresInSeconds})
}

func (s *server) bgpRollback(r *request) (any, error) {
	var body struct {
		TargetRevision     string `json:"target_revision"`
		PeerChangeID       string `json:"peer_change_id"`
		PeerTargetRevision string `json:"peer_target_revision"`
		Reason             string `json:"reason"`
		ExpiresInSeconds   uint32 `json:"expires_in_seconds"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	ttl := 24 * time.Hour
	if body.ExpiresInSeconds != 0 {
		ttl = time.Duration(body.ExpiresInSeconds) * time.Second
	}
	ctx := routing.WithRequestID(r.Context(), r.requestID)
	if body.PeerChangeID != "" || body.PeerTargetRevision != "" {
		if body.PeerChangeID == "" || body.PeerTargetRevision == "" {
			return nil, problem{400, "invalid_request", "请同时提供对端计划和对端版本"}
		}
		return s.Routing.RollbackLinked(ctx, r.principal.ID, r.Header.Get("Idempotency-Key"),
			r.PathValue("change"), body.TargetRevision, body.PeerChangeID, body.PeerTargetRevision, body.Reason, ttl)
	}
	return s.Routing.Rollback(ctx, r.principal.ID, r.Header.Get("Idempotency-Key"),
		r.PathValue("change"), body.TargetRevision, body.Reason, ttl)
}

func (s *server) bgpHealth(r *request) (any, error) {
	items, err := s.Routing.Health(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) bgpAuthorizations(r *request) (any, error) {
	items, err := s.Routing.ListPrefixAuthorizations(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) bgpAuthorizePrefix(r *request) (any, error) {
	var body struct {
		Prefix    string    `json:"prefix"`
		OriginASN uint32    `json:"origin_asn"`
		MaxLen    uint32    `json:"max_len"`
		Purpose   string    `json:"purpose"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Routing.AuthorizePrefix(r.Context(), r.principal.ID, routing.PrefixAuthorizationInput{
		Prefix: body.Prefix, OriginASN: body.OriginASN, MaxLen: body.MaxLen, Purpose: body.Purpose, ExpiresAt: body.ExpiresAt,
	})
}

func (s *server) bgpCreateLink(r *request) (any, error) {
	var body struct {
		LeftPlan        string   `json:"left_plan"`
		RightPlan       string   `json:"right_plan"`
		LeftEndpointIP  string   `json:"left_endpoint_ip"`
		RightEndpointIP string   `json:"right_endpoint_ip"`
		LeftPort        uint32   `json:"left_port"`
		RightPort       uint32   `json:"right_port"`
		LeftTunnel      string   `json:"left_tunnel"`
		RightTunnel     string   `json:"right_tunnel"`
		LeftAllowed     []string `json:"left_allowed_prefixes"`
		RightAllowed    []string `json:"right_allowed_prefixes"`
		MTU             uint32   `json:"mtu"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Routing.CreateLink(routing.WithRequestID(r.Context(), r.requestID), r.principal.ID, routing.LinkInput{
		LeftPlan: body.LeftPlan, RightPlan: body.RightPlan,
		LeftEndpointIP: body.LeftEndpointIP, RightEndpointIP: body.RightEndpointIP,
		LeftPort: body.LeftPort, RightPort: body.RightPort, LeftTunnel: body.LeftTunnel,
		RightTunnel: body.RightTunnel, LeftAllowed: body.LeftAllowed, RightAllowed: body.RightAllowed, MTU: body.MTU,
	})
}

func (s *server) bgpPreviewAnycast(r *request) (any, error) {
	var input cdn.AnycastRequest
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	items, err := s.Routing.ListRouterMachines(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, m := range items {
		if m.Lifecycle != "draining" && m.Lifecycle != "retired" && m.Lifecycle != "revoked" {
			known[m.ID] = true
		}
	}
	return cdn.PreviewAnycast(input, known)
}
