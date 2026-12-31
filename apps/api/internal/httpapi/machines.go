package httpapi

import (
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/fleet"
	"edge.local/platform/contracts/release"
)

func (s *server) machines(r *request) (any, error) {
	q := r.URL.Query()
	if len(q["search"]) > 1 || len(q["lifecycle"]) > 1 || len(q["capability"]) > 1 {
		return nil, invalid
	}
	filter := fleet.MachineFilter{Search: q.Get("search"), Lifecycle: q.Get("lifecycle"), Capability: q.Get("capability")}
	return rowPage(s, r, func(cursor string, limit int) ([]fleet.Machine, error) {
		return s.Fleet.SearchMachines(r.Context(), cursor, limit, filter)
	}, func(v fleet.Machine) string { return v.ID })
}
func (s *server) machine(r *request) (any, error) {
	return s.Fleet.Machine(r.Context(), r.PathValue("id"))
}
func (s *server) probeStatus(r *request) (any, error) {
	return s.Fleet.ProbeStatus(r.Context(), r.PathValue("id"), r.PathValue("job"))
}
func (s *server) command(r *request, cmd fleet.Command) (fleet.Result, error) {
	return s.Fleet.Execute(r.Context(), r.principal.ID, r.Header.Get("Idempotency-Key"), r.requestID, cmd)
}
func (s *server) createMachine(r *request) (any, error) {
	var body struct {
		Name         string  `json:"name"`
		FaultDomain  string  `json:"fault_domain"`
		PoolID       string  `json:"pool_id"`
		ForwardProxy bool    `json:"forward_proxy"`
		HTTPPort     *uint16 `json:"http_port"`
		SOCKS5Port   *uint16 `json:"socks5_port"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	cmd := fleet.Command{Action: fleet.Create, Name: body.Name, FaultDomain: body.FaultDomain, PoolID: body.PoolID, ForwardProxy: body.ForwardProxy}
	if body.HTTPPort != nil || body.SOCKS5Port != nil {
		if body.HTTPPort == nil || body.SOCKS5Port == nil || *body.HTTPPort == 0 || *body.SOCKS5Port == 0 {
			return nil, invalid
		}
		cmd.HTTPPort, cmd.SOCKS5Port = *body.HTTPPort, *body.SOCKS5Port
	}
	result, err := s.command(r, cmd)
	return receipt(r, result.ID, "created"), err
}

func (s *server) issueEnrollment(r *request) (any, error) {
	var body struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	endpoints := s.ControlEndpoints
	if s.Control != nil {
		endpoints = s.Control.Current().Endpoints()
		if len(endpoints) == 0 {
			return nil, problem{409, "control_not_configured", "请超级管理员先在平台设置中填写节点控制域名。"}
		}
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Issue, MachineID: r.PathValue("id"), ExpiresAt: body.ExpiresAt})
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": result.ID, "value": result.Token, "expires_at": body.ExpiresAt.UTC(), "endpoints": endpoints}, nil
}

func (s *server) revokeMachine(r *request) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Revoke, MachineID: r.PathValue("id"), Reason: body.Reason})
	return receipt(r, result.ID, "revoked"), err
}

func (s *server) machineResources(r *request) (any, error) {
	return s.Fleet.Resources(r.Context(), r.PathValue("id"))
}

func (s *server) configureMachine(r *request) (any, error) {
	version, err := requiredRevision(r, fleet.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var input struct {
		Region    *string `json:"region"`
		Facility  *string `json:"facility"`
		Routing   *bool   `json:"routing"`
		CDN       *bool   `json:"cdn"`
		Proxy     *bool   `json:"proxy"`
		Capacity  *uint32 `json:"capacity_mbps"`
		CDNRate   *uint32 `json:"cdn_mbps"`
		ProxyRate *uint32 `json:"proxy_mbps"`
	}
	if err := decode(r, &input); err != nil {
		return nil, err
	}
	if input.Region == nil || input.Facility == nil || input.Routing == nil || input.CDN == nil || input.Proxy == nil || input.Capacity == nil || input.CDNRate == nil || input.ProxyRate == nil {
		return nil, invalid
	}
	body := fleet.Budget{Region: *input.Region, Facility: *input.Facility, Routing: *input.Routing, CDN: *input.CDN, Proxy: *input.Proxy, Capacity: *input.Capacity, CDNRate: *input.CDNRate, ProxyRate: *input.ProxyRate}
	result, err := s.command(r, fleet.Command{Action: fleet.Configure, MachineID: r.PathValue("id"), Revision: version, Policy: &body})
	return receipt(r, result.ID, "updated"), err
}

func (s *server) drainMachine(r *request) (any, error) {
	var body struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Drain, MachineID: r.PathValue("id"), Confirmation: body.Confirmation})
	return receipt(r, result.ID, "draining"), err
}

func (s *server) undrainMachine(r *request) (any, error) {
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Undrain, MachineID: r.PathValue("id")})
	return receipt(r, result.ID, result.State), err
}

func (s *server) machineHistory(r *request) (any, error) {
	limit := 120
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 512 {
			return nil, invalid
		}
		limit = n
	}
	items, err := s.Fleet.MachineHistory(r.Context(), r.PathValue("id"), limit)
	if err != nil {
		return nil, err
	}
	return map[string]any{"items": items}, nil
}

func (s *server) startProbe(r *request) (any, error) {
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Probe, MachineID: r.PathValue("id")})
	return receipt(r, result.ID, "queued"), err
}

func (s *server) discoveryTokens(r *request) (any, error) {
	query := r.URL.Query()
	active := query.Get("active")
	if len(query["active"]) > 1 || query.Has("active") && active != "true" && active != "false" {
		return nil, invalid
	}
	cursor, limit, err := s.pagination(r)
	if err != nil {
		return nil, err
	}
	items, err := s.Fleet.DiscoveryTokens(r.Context(), cursor, limit, active == "true")
	if err != nil {
		return nil, err
	}
	result := map[string]any{"items": items[:min(limit, len(items))], "control_version": release.Version}
	if len(items) > limit {
		result["next_cursor"] = s.signCursor(r, items[limit-1].ID)
	}
	return result, nil
}

func (s *server) createDiscoveryToken(r *request) (any, error) {
	var body struct {
		NamePrefix  string    `json:"name_prefix"`
		FaultDomain string    `json:"fault_domain"`
		MaxUses     uint32    `json:"max_uses"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	endpoints := s.ControlEndpoints
	if s.Control != nil {
		endpoints = s.Control.Current().Endpoints()
		if len(endpoints) == 0 {
			return nil, problem{409, "control_not_configured", "请超级管理员先在平台设置中填写节点控制域名。"}
		}
	}
	item, value, err := s.Fleet.CreateDiscoveryToken(r.Context(), r.principal.ID, r.Header.Get("Idempotency-Key"), r.requestID, fleet.DiscoveryTokenInput{
		NamePrefix:  body.NamePrefix,
		FaultDomain: body.FaultDomain,
		MaxUses:     body.MaxUses,
		ExpiresAt:   body.ExpiresAt,
	})
	if err != nil {
		return nil, err
	}
	return fleet.IssuedDiscoveryToken{
		DiscoveryToken: item,
		Value:          value,
		Endpoints:      endpoints,
	}, nil
}

func (s *server) revokeDiscoveryToken(r *request) (any, error) {
	if err := decode(r, &struct{}{}); err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	err := s.Fleet.RevokeDiscoveryToken(r.Context(), r.principal.ID, r.Header.Get("Idempotency-Key"), r.requestID, id)
	return receipt(r, id, "revoked"), err
}

func (s *server) machineSummary(r *request) (any, error) {
	return s.Fleet.Summary(r.Context())
}

func (s *server) machineDeployments(r *request) (any, error) {
	return rowPage(s, r, func(cursor string, limit int) ([]fleet.Deployment, error) {
		return s.Fleet.Deployments(r.Context(), r.PathValue("id"), cursor, limit)
	}, func(d fleet.Deployment) string { return d.ID })
}

func (s *server) updateMachine(r *request) (any, error) {
	version, err := requiredRevision(r, fleet.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var body struct {
		Name        string `json:"name"`
		FaultDomain string `json:"fault_domain"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	result, err := s.command(r, fleet.Command{Action: fleet.Edit, MachineID: r.PathValue("id"), Name: body.Name, FaultDomain: body.FaultDomain, Revision: version})
	return receipt(r, result.ID, "updated"), err
}
