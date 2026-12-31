package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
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
	issued, err := s.Subscription.CreateSubscription(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"),
		subscription.CreateInput{EntitlementID: body.EntitlementID, Name: body.Name,
			Format: body.Format, ExpiresAt: body.ExpiresAt})
	if err != nil {
		return nil, err
	}
	return s.enrichIssuedURLs(r, issued), nil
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
	issued, err := s.Subscription.RotateSubscription(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"),
		r.PathValue("id"), *body.RotateIdentity)
	if err != nil {
		return nil, err
	}
	return s.enrichIssuedURLs(r, issued), nil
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

func (s *server) enrichIssuedURLs(r *request, issued subscription.Issued) subscription.Issued {
	cfg := s.loadSubscriptionDelivery(r.Context())
	if len(cfg.Domains) > 0 {
		seed := s.subRotateSeq.Add(1) - 1
		issued.URL, issued.URLs = cfg.FormatURLs(issued.Value, seed)
		return issued
	}
	if origin := RequestOrigin(r.Request, s.Origin, s.tlsEnabled(), s.TrustedProxyIPs); origin != "" {
		issued.URL = origin + cfg.RenderPath(issued.Value)
		issued.URLs = []string{issued.URL}
	}
	return issued
}

func (s *server) subscriptionToken(r *request) (any, error) {
	cfg := s.loadSubscriptionDelivery(r.Context())
	if cfg.DisablePortalPath && len(cfg.Domains) > 0 {
		return silentNotFoundResponse{}, nil
	}
	ip, ok := s.source(r.Request)
	if !ok {
		if cfg.SilentErrors {
			return silentNotFoundResponse{}, nil
		}
		return nil, invalid
	}
	if !s.subThrottle.allow(ipBucket(ip), time.Now(), 60) {
		if cfg.SilentErrors {
			return silentNotFoundResponse{}, nil
		}
		return nil, rateLimited
	}
	raw, err := s.Subscription.RenderToken(r.Context(), r.PathValue("token"))
	if err != nil {
		if cfg.SilentErrors {
			return silentNotFoundResponse{}, nil
		}
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func (s *server) loadSubscriptionDelivery(ctx context.Context) platformsettings.SubscriptionDelivery {
	now := time.Now()
	s.subDeliveryMu.RLock()
	if !s.subDeliveryAt.IsZero() && now.Sub(s.subDeliveryAt) < 5*time.Second {
		cached := s.subDelivery
		s.subDeliveryMu.RUnlock()
		return cached
	}
	s.subDeliveryMu.RUnlock()
	if s.Settings == nil {
		return platformsettings.SubscriptionDelivery{
			Domains:      []string{},
			PathTemplate: platformsettings.DefaultSubscriptionPathTemplate,
			Rotation:     "round_robin",
		}
	}

	loaded, err := s.Settings.SubscriptionDelivery(ctx)
	if err != nil {
		return platformsettings.SubscriptionDelivery{
			Domains:      []string{},
			PathTemplate: platformsettings.DefaultSubscriptionPathTemplate,
			Rotation:     "round_robin",
		}
	}
	s.subDeliveryMu.Lock()
	s.subDelivery = loaded
	s.subDeliveryAt = now
	s.subDeliveryMu.Unlock()
	return loaded
}

func (s *server) invalidateSubscriptionDelivery() {
	s.subDeliveryMu.Lock()
	s.subDeliveryAt = time.Time{}
	s.subDeliveryMu.Unlock()
}

func (s *server) isTrustedHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.tlsEnabled() {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !slices.Contains(s.TrustedProxyIPs, peer.Addr().Unmap()) {
		return false
	}
	proto := r.Header.Values("X-Forwarded-Proto")
	return len(proto) == 1 && strings.EqualFold(strings.TrimSpace(proto[0]), "https")
}

func writeSilentNotFound(w http.ResponseWriter) {
	w.Header().Del("X-Request-ID")
	w.Header().Del("Content-Security-Policy")
	w.Header().Del("Strict-Transport-Security")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}

func (s *server) serveSubscriptionToken(w http.ResponseWriter, r *http.Request, token string, cfg platformsettings.SubscriptionDelivery) {
	ip, ok := s.source(r)
	if !ok {
		if cfg.SilentErrors {
			writeSilentNotFound(w)
			return
		}
		s.writeProblem(w, r, invalid)
		return
	}
	if !s.subThrottle.allow(ipBucket(ip), time.Now(), 60) {
		if cfg.SilentErrors {
			writeSilentNotFound(w)
			return
		}
		s.writeProblem(w, r, rateLimited)
		return
	}
	raw, err := s.Subscription.RenderToken(r.Context(), token)
	if err != nil {
		if cfg.SilentErrors {
			writeSilentNotFound(w)
			return
		}
		s.writeProblem(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *server) writeProblem(w http.ResponseWriter, _ *http.Request, err error) {
	p := classify(err)
	w.Header().Set("Content-Type", "application/problem+json")
	if p.status == 429 {
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(p.status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":      p.code,
		"detail":    p.detail,
		"retryable": p.status == 429 || p.status == 503,
	})
}
