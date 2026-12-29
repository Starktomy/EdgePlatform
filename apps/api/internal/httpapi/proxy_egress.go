package httpapi

import (
	"edge.local/platform/apps/api/internal/provision"
)

func (s *server) proxyMachines(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.ProxyMachine, error) {
		return s.Provision.ProxyMachines(r.Context(), r.principal.ID, after, limit)
	}, func(row provision.ProxyMachine) string { return row.ID })
}

func (s *server) egressPools(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.EgressPool, error) {
		return s.Provision.EgressPools(r.Context(), r.principal.ID, after, limit)
	}, func(row provision.EgressPool) string { return row.ID })
}

func (s *server) createEgressPool(r *request) (any, error) {
	var body struct {
		Name      string `json:"name"`
		Region    string `json:"region"`
		Exclusive *bool  `json:"exclusive_ip"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Exclusive == nil {
		return nil, invalid
	}
	id, err := s.Provision.CreateEgressPool(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), body.Name, body.Region, *body.Exclusive)
	return receipt(r, id, "created"), proxyRuleProblem(err)
}

func (s *server) egressMembers(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.EgressMember, error) {
		return s.Provision.EgressMembers(r.Context(), r.principal.ID, r.PathValue("pool"), after, limit)
	}, func(row provision.EgressMember) string { return row.MachineID })
}

func (s *server) addEgressMember(r *request) (any, error) {
	var body provision.EgressInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.AddEgressMember(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("pool"), body)
	return receipt(r, id, "created"), proxyRuleProblem(err)
}

func (s *server) selectEgress(r *request) (any, error) {
	var body struct {
		Member *string `json:"member_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.Member == nil {
		return nil, invalid
	}
	version, err := requiredRevision(r, provision.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	id, err := s.Provision.SelectEgressPool(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"), r.PathValue("machine"), *body.Member, version)
	return receipt(r, id, "selected"), proxyRuleProblem(err)
}

func (s *server) removeEgress(r *request) (any, error) {
	if r.Header.Get("If-Match") == "" {
		return nil, problem{428, "precondition_required", "缺少删除条件"}
	}
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != "*" {
		return nil, provision.ErrPrecondition
	}
	ctx := provision.WithRequestID(r.Context(), r.requestID)
	pool, id := r.PathValue("pool"), r.PathValue("id")
	key := r.Header.Get("Idempotency-Key")
	var err error
	if id == "" {
		id, err = s.Provision.RemoveEgressPool(ctx, r.principal.ID, key, pool)
	} else {
		id, err = s.Provision.RemoveEgressMember(ctx, r.principal.ID, key, pool, id)
	}
	return receipt(r, id, "removed"), proxyRuleProblem(err)
}
