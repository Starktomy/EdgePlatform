package httpapi

import "edge.local/platform/apps/api/internal/provision"

func (s *server) proxyNodes(r *request) (any, error) {
	q := r.URL.Query()
	if len(q["machine_id"]) > 1 {
		return nil, invalid
	}
	return rowPage(s, r, func(after string, limit int) ([]provision.NodeRecord, error) {
		return s.Provision.NodesPage(r.Context(), r.principal.ID, q.Get("machine_id"), after, limit)
	}, func(n provision.NodeRecord) string { return n.ID })
}

func (s *server) proxyUpdateNode(r *request) (any, error) {
	rev, err := requiredRevision(r, provision.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var body provision.NodeEdit
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.UpdateNode(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("id"), rev, body)
	return receipt(r, id, "updated"), proxyRuleProblem(err)
}

func (s *server) proxyMigrateNode(r *request) (any, error) {
	var body provision.NodeMove
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.MigrateNode(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("id"), body)
	return receipt(r, id, "updated"), proxyRuleProblem(err)
}
