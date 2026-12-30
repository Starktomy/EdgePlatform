package httpapi

import (
	"encoding/json"
	"time"

	"edge.local/platform/apps/api/internal/subscription"
)

func (s *server) proxySubscriptions(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]subscription.Subscription, error) {
		return s.Subscription.SubscriptionsPage(r.Context(), r.principal.ID,
			r.PathValue("project"), after, limit)
	}, func(item subscription.Subscription) string { return item.ID })
}

func (s *server) createProxySubscription(r *request) (any, error) {
	var body struct {
		EntitlementID string     `json:"entitlement_id"`
		Name          string     `json:"name"`
		Format        string     `json:"format"`
		ExpiresAt     *time.Time `json:"expires_at"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Subscription.CreateSubscription(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"),
		subscription.CreateInput{EntitlementID: body.EntitlementID, Name: body.Name,
			Format: body.Format, ExpiresAt: body.ExpiresAt})
}

func (s *server) rotateProxySubscription(r *request) (any, error) {
	var body struct {
		RotateIdentity *bool `json:"rotate_identity"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.RotateIdentity == nil {
		return nil, invalid
	}
	return s.Subscription.RotateSubscription(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"),
		r.PathValue("id"), *body.RotateIdentity)
}

func (s *server) revokeProxySubscription(r *request) (any, error) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		return nil, problem{428, "precondition_required", "缺少订阅版本条件"}
	}
	if len(values) != 1 || values[0] != "*" {
		return nil, problem{412, "precondition_failed", "订阅版本条件不匹配"}
	}
	id := r.PathValue("id")
	err := s.Subscription.RevokeSubscription(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"), id)
	return receipt(r, id, "revoked"), err
}

func (s *server) subscriptionToken(r *request) (any, error) {
	ip, ok := s.source(r.Request)
	if !ok {
		return nil, invalid
	}
	if !s.subThrottle.allow(ipBucket(ip), time.Now(), 60) {
		return nil, rateLimited
	}
	raw, err := s.Subscription.RenderToken(r.Context(), r.PathValue("token"))
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}
