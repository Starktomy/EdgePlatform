package httpapi

import "edge.local/platform/apps/api/internal/tenancy"

func tenancyUnavailable() error {
	return problem{503, "service_unavailable", "组织服务暂时不可用，请稍后重试"}
}

func requireTenancyPrecondition(r *request) error {
	if r.Header.Get("If-Match") != "*" {
		return invalid
	}
	return nil
}

func (s *server) organizationMembers(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	return rowPage(s, r, func(after string, limit int) ([]tenancy.Member, error) {
		return s.Tenancy.MembersPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(item tenancy.Member) string { return item.ID })
}

func (s *server) addOrganizationMember(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	var body struct {
		Email   string `json:"email"`
		RoleKey string `json:"role_key"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.AddMember(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.Header.Get("Idempotency-Key"), body.Email, body.RoleKey)
	return receipt(r, id, "added"), err
}

func (s *server) setOrganizationMemberRole(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	var body struct {
		RoleKey string `json:"role_key"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.SetMemberRole(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.Header.Get("Idempotency-Key"), r.PathValue("id"), body.RoleKey)
	return receipt(r, id, "updated"), err
}

func (s *server) removeOrganizationMember(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.RemoveMember(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.Header.Get("Idempotency-Key"), r.PathValue("id"))
	return receipt(r, id, "removed"), err
}

func (s *server) createOrganizationProject(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	var body struct {
		Name string `json:"name"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.CreateProject(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.Header.Get("Idempotency-Key"), body.Name)
	return receipt(r, id, "created"), err
}

func (s *server) organizationProjectRoles(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	return rowPage(s, r, func(after string, limit int) ([]tenancy.ProjectRole, error) {
		return s.Tenancy.ProjectRolesPage(r.Context(), r.principal.ID, r.PathValue("org"),
			r.PathValue("project"), after, limit)
	}, func(item tenancy.ProjectRole) string { return item.ID })
}

func (s *server) setOrganizationProjectRole(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	var body struct {
		RoleKey string `json:"role_key"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.SetProjectRole(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.PathValue("project"), r.Header.Get("Idempotency-Key"),
		r.PathValue("id"), body.RoleKey)
	return receipt(r, id, "updated"), err
}

func (s *server) removeOrganizationProjectRole(r *request) (any, error) {
	if s.Tenancy == nil {
		return nil, tenancyUnavailable()
	}
	if err := requireTenancyPrecondition(r); err != nil {
		return nil, err
	}
	id, err := s.Tenancy.RemoveProjectRole(tenancy.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("org"), r.PathValue("project"), r.Header.Get("Idempotency-Key"), r.PathValue("id"))
	return receipt(r, id, "removed"), err
}
