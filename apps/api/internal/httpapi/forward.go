package httpapi

import "edge.local/platform/apps/api/internal/commerce"

func (s *server) forwardLogins(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.ForwardLogin, error) {
		return s.Commerce.ForwardLoginsPage(r.Context(), r.principal.ID, r.PathValue("project"), after, limit)
	}, func(v commerce.ForwardLogin) string { return v.ID })
}

func (s *server) createForwardLogin(r *request) (any, error) {
	var body struct {
		EntitlementID string `json:"entitlement_id"`
		Username      string `json:"username"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Commerce.CreateForwardLogin(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.Header.Get("Idempotency-Key"), body.EntitlementID, body.Username)
}

func (s *server) rotateForwardLogin(r *request) (any, error) {
	var body struct {
		CloseExisting bool `json:"close_existing"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if !body.CloseExisting {
		return nil, invalid
	}
	return s.Commerce.RotateForwardLogin(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.Header.Get("Idempotency-Key"), r.PathValue("id"))
}

func (s *server) revokeForwardLogin(r *request) (any, error) {
	if len(r.Header.Values("If-Match")) == 0 {
		return nil, problem{428, "precondition_required", "缺少代理账号条件"}
	}
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != "*" {
		return nil, problem{412, "precondition_failed", "代理账号条件不匹配"}
	}
	id := r.PathValue("id")
	err := s.Commerce.RevokeForwardLogin(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.Header.Get("Idempotency-Key"), id)
	return receipt(r, id, "revoked"), err
}
