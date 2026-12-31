package httpapi

import (
	"encoding/json"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/provision"
)

func proxyRuleProblem(err error) error {
	if err == nil {
		return nil
	}
	var rule *provision.RuleError
	if errors.As(err, &rule) {
		if errors.Is(err, provision.ErrNotFound) {
			return problem{404, rule.Code, rule.Detail}
		}
		return problem{409, rule.Code, rule.Detail}
	}
	return err
}

func (s *server) proxyServices(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.ServiceRecord, error) {
		return s.Provision.ServicesPage(r.Context(), r.principal.ID, after, limit)
	}, func(service provision.ServiceRecord) string { return service.ID })
}

func (s *server) proxyCreateService(r *request) (any, error) {
	var body struct {
		Name          string          `json:"name"`
		Protocol      string          `json:"protocol"`
		MinReady      uint32          `json:"min_ready"`
		TemplateID    string          `json:"template_id"`
		LinkTransport string          `json:"link_transport"`
		SecurityMode  string          `json:"security_mode"`
		FlowKey       string          `json:"flow_key"`
		ClientOptions json.RawMessage `json:"client_options"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	service, err := s.Provision.CreateService(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), provision.CreateServiceInput{
			Name: body.Name, Protocol: body.Protocol, MinReady: body.MinReady, TemplateID: body.TemplateID,
			LinkTransport: body.LinkTransport, SecurityMode: body.SecurityMode, FlowKey: body.FlowKey,
			ClientOptions: body.ClientOptions,
		})
	return receipt(r, service.ID, "created"), proxyRuleProblem(err)
}

func (s *server) proxyEndpoints(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.EndpointRecord, error) {
		return s.Provision.EndpointsPage(r.Context(), r.principal.ID, after, limit)
	}, func(endpoint provision.EndpointRecord) string { return endpoint.NodeID })
}

func (s *server) proxyCreateEndpoint(r *request) (any, error) {
	var body struct {
		NodeName             string `json:"node_name"`
		GroupID              string `json:"group_id"`
		GroupRevision        uint64 `json:"group_revision,string"`
		ServiceID            string `json:"service_id"`
		Host                 string `json:"host"`
		Port                 uint16 `json:"port"`
		Transport            string `json:"transport"`
		MachineID            string `json:"machine_id"`
		ListenAddress        string `json:"listen_address"`
		ListenPort           uint16 `json:"listen_port"`
		TLSCertificateSHA256 string `json:"tls_certificate_sha256"`
		Weight               uint32 `json:"weight"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	endpoint, err := s.Provision.CreateEndpoint(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), provision.CreateEndpointInput{
			NodeName: body.NodeName, GroupID: body.GroupID, GroupRevision: body.GroupRevision, ServiceID: body.ServiceID, Host: body.Host, Port: body.Port, Transport: body.Transport,
			MachineID: body.MachineID, ListenAddress: body.ListenAddress, ListenPort: body.ListenPort,
			TLSCertificateSHA256: body.TLSCertificateSHA256, Weight: body.Weight,
		})
	return receipt(r, endpoint.ID, "created"), proxyRuleProblem(err)
}

func (s *server) proxyGroups(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.GroupRecord, error) {
		return s.Provision.GroupsPage(r.Context(), r.principal.ID, after, limit)
	}, func(group provision.GroupRecord) string { return group.ID })
}

func (s *server) proxyCreateGroup(r *request) (any, error) {
	var body struct {
		Name        string   `json:"name"`
		Region      string   `json:"region"`
		EndpointIDs []string `json:"endpoint_ids"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	group, err := s.Provision.CreateGroup(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), provision.CreateGroupInput{
			Name: body.Name, Region: body.Region, EndpointIDs: body.EndpointIDs,
		})
	return receipt(r, group.ID, "created"), proxyRuleProblem(err)
}

func (s *server) proxyGrantRight(r *request) (any, error) {
	var body struct {
		GroupID    string     `json:"group_id"`
		ValidUntil *time.Time `json:"valid_until"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	right, err := s.Provision.GrantRight(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("entitlement"), r.Header.Get("Idempotency-Key"), provision.GrantRightInput{
			GroupID: body.GroupID, ValidUntil: body.ValidUntil,
		})
	return receipt(r, right.ID, "granted"), proxyRuleProblem(err)
}

func (s *server) proxyCreateRelease(r *request) (any, error) {
	var body struct {
		ExpiresInSeconds uint32 `json:"expires_in_seconds"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	status, err := s.Provision.PublishRelease(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.PathValue("machine"), r.Header.Get("Idempotency-Key"), provision.ReleaseInput{
			ExpiresInSeconds: body.ExpiresInSeconds,
		})
	return status, proxyRuleProblem(err)
}

func (s *server) proxyLatestRelease(r *request) (any, error) {
	status, err := s.Provision.LatestRelease(r.Context(), r.principal.ID, r.PathValue("machine"))
	return status, proxyRuleProblem(err)
}

func proxyDeleteCondition(r *request) error {
	if r.Header.Get("If-Match") == "" {
		return problem{428, "precondition_required", "缺少删除条件"}
	}
	if len(r.Header.Values("If-Match")) != 1 || r.Header.Get("If-Match") != "*" {
		return provision.ErrPrecondition
	}
	return nil
}

func (s *server) proxyEntitlements(r *request) (any, error) {
	query := r.URL.Query()
	if len(query["search"]) > 1 {
		return nil, invalid
	}
	return rowPage(s, r, func(after string, limit int) ([]provision.SubscriptionGrant, error) {
		return s.Provision.SubscriptionGrants(r.Context(), r.principal.ID, query.Get("search"), after, limit)
	}, func(row provision.SubscriptionGrant) string { return row.ID })
}

func (s *server) proxyRights(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]provision.GroupRightRecord, error) {
		return s.Provision.GroupRights(r.Context(), r.principal.ID, r.PathValue("entitlement"), after, limit)
	}, func(row provision.GroupRightRecord) string { return row.ID })
}

func (s *server) proxyRevokeRight(r *request) (any, error) {
	if err := proxyDeleteCondition(r); err != nil {
		return nil, err
	}
	id, err := s.Provision.RevokeRight(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), r.PathValue("entitlement"), r.PathValue("id"))
	return receipt(r, id, "revoked"), proxyRuleProblem(err)
}

func (s *server) proxyEntitlementQuota(r *request) (any, error) {
	if s.Metering == nil {
		return nil, errors.New("metering unavailable")
	}
	return s.Metering.AdminQuotaBreakdown(r.Context(), r.PathValue("entitlement"))
}

func (s *server) proxyUpdateService(r *request) (any, error) {
	version, err := requiredRevision(r, provision.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var body struct {
		Name     *string `json:"name"`
		MinReady *uint32 `json:"min_ready"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.UpdateService(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), r.PathValue("id"), version, provision.ServiceEdit{Name: body.Name, MinReady: body.MinReady})
	return receipt(r, id, "updated"), proxyRuleProblem(err)
}

func (s *server) proxyUpdateEndpointAddress(r *request) (any, error) {
	version, err := requiredRevision(r, provision.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var body struct {
		Host string `json:"host"`
		Port uint16 `json:"port"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.UpdateEndpointAddress(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), r.PathValue("id"), version, body.Host, body.Port)
	return receipt(r, id, "updated"), proxyRuleProblem(err)
}

func (s *server) proxyUpdateGroup(r *request) (any, error) {
	version, err := requiredRevision(r, provision.ErrPrecondition)
	if err != nil {
		return nil, err
	}
	var body struct {
		Name        string   `json:"name"`
		Region      string   `json:"region"`
		EndpointIDs []string `json:"endpoint_ids"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Provision.UpdateGroup(provision.WithRequestID(r.Context(), r.requestID), r.principal.ID,
		r.Header.Get("Idempotency-Key"), r.PathValue("id"), version, provision.CreateGroupInput{Name: body.Name, Region: body.Region, EndpointIDs: body.EndpointIDs})
	return receipt(r, id, "updated"), proxyRuleProblem(err)
}
