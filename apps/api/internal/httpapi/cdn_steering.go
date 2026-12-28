package httpapi

import "edge.local/platform/apps/api/internal/cdn"

func (s *server) cdnSteering(r *request) (any, error) {
	return s.CDN.Steering(r.Context(), r.principal.ID, r.PathValue("project"), r.PathValue("site"))
}

func (s *server) configureCDNSteering(r *request) (any, error) {
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	var body cdn.SteeringConfig
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.CDN.ConfigureSteering(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.PathValue("site"), r.PathValue("claim"), r.Header.Get("Idempotency-Key"), body)
	return receipt(r, id, "configured"), err
}

func (s *server) disableCDNSteering(r *request) (any, error) {
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	id, err := s.CDN.DisableSteering(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.PathValue("site"), r.PathValue("claim"), r.Header.Get("Idempotency-Key"))
	return receipt(r, id, "disabled"), err
}

func (s *server) reconcileCDNSteering(r *request) (any, error) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.CDN.ReconcileSteering(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("project"), r.PathValue("site"), r.PathValue("claim"))
}
