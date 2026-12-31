package httpapi

import "edge.local/platform/apps/api/internal/cdn"

func (s *server) cdnClusters(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]cdn.Cluster, error) {
		return s.CDN.ClustersPage(r.Context(), r.principal.ID, after, limit)
	}, func(c cdn.Cluster) string { return c.ID })
}

func (s *server) cdnPutCluster(r *request) (any, error) {
	revision, err := cdnIfMatch(r)
	if err != nil {
		return nil, err
	}
	var input struct {
		Members []cdn.ClusterMember `json:"members"`
	}
	if err = decode(r, &input); err != nil {
		return nil, err
	}
	out, err := s.CDN.PutCluster(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("pool"), r.Header.Get("Idempotency-Key"), revision, input.Members)
	return out, cdnRuleProblem(err)
}

func (s *server) cdnDistribution(r *request) (any, error) {
	out, err := s.CDN.Distribution(r.Context(), r.principal.ID, r.PathValue("site"))
	return out, cdnRuleProblem(err)
}

func (s *server) cdnPreviewDistribution(r *request) (any, error) {
	var input cdn.DistributionInput
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	out, err := s.CDN.PreviewDistribution(r.Context(), r.principal.ID, r.PathValue("site"), input)
	return out, cdnRuleProblem(err)
}

func (s *server) cdnApplyDistribution(r *request) (any, error) {
	var v struct {
		Input  cdn.DistributionInput `json:"input"`
		Digest string                `json:"digest"`
	}
	if err := decode(r, &v); err != nil {
		return nil, err
	}
	out, err := s.CDN.ApplyDistribution(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("site"), r.Header.Get("Idempotency-Key"), v.Digest, v.Input)
	return out, cdnRuleProblem(err)
}

func (s *server) cdnConfirmDistributionDrain(r *request) (any, error) {
	var v struct {
		Revision string `json:"revision"`
	}
	if err := decode(r, &v); err != nil {
		return nil, err
	}
	out, err := s.CDN.ConfirmDistributionDrain(cdn.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("site"), r.Header.Get("Idempotency-Key"), v.Revision)
	return out, cdnRuleProblem(err)
}
