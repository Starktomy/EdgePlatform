package httpapi

import "edge.local/platform/apps/api/internal/routing"

func (s *server) securityOverview(r *request) (any, error) {
	out, err := s.Routing.Security(r.Context(), r.principal.ID)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(out.Revision))
	}
	return out, err
}

func (s *server) securityChange(r *request) (any, error) {
	revision, err := requiredRevision(r, routing.ErrPolicyRevision)
	if err != nil {
		return nil, err
	}
	var change routing.SecurityChange
	if err = decode(r, &change); err != nil {
		return nil, err
	}
	out, err := s.Routing.ChangeSecurity(routing.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), revision, change)
	if err == nil {
		r.w.Header().Set("ETag", revisionTag(out.Revision))
	}
	return out, err
}
