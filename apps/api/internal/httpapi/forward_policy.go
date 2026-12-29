package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/apps/api/internal/subscription"
)

type accessPolicyBody struct {
	MaxConnections *uint32   `json:"max_connections"`
	MaxDevices     *uint32   `json:"max_devices"`
	RateBps        *string   `json:"rate_bps"`
	Sources        *[]string `json:"sources"`
}

func (b accessPolicyBody) input() (proxycontrol.PolicyUpdate, bool) {
	if b.MaxConnections == nil || b.MaxDevices == nil || b.RateBps == nil || b.Sources == nil {
		return proxycontrol.PolicyUpdate{}, false
	}
	return proxycontrol.PolicyUpdate{MaxConnections: *b.MaxConnections, MaxDevices: *b.MaxDevices,
		RateBps: *b.RateBps, Sources: *b.Sources}, true
}

// Access policies start at revision zero. The zero tag lets a client safely
// initialize a policy without first manufacturing an empty database row.
func requiredPolicyRevision(r *request) (uint64, error) {
	tag := r.Header.Get("If-Match")
	if tag == "" {
		return 0, problem{428, "precondition_required", "缺少访问策略版本条件"}
	}
	if len(r.Header.Values("If-Match")) != 1 || !strings.HasPrefix(tag, `"`) || !strings.HasSuffix(tag, `"`) {
		return 0, proxycontrol.ErrPolicyRevision
	}
	revision, err := strconv.ParseUint(strings.Trim(tag, `"`), 10, 64)
	if err != nil || revisionTag(revision) != tag {
		return 0, proxycontrol.ErrPolicyRevision
	}
	return revision, nil
}

func setPolicyETag(w http.ResponseWriter, policy proxycontrol.AccountPolicy) {
	revision, err := strconv.ParseUint(policy.Revision, 10, 64)
	if err == nil {
		w.Header().Set("ETag", revisionTag(revision))
	}
}

func (s *server) updateForwardAccessPolicy(r *request) (any, error) {
	var body accessPolicyBody
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	input, ok := body.input()
	if !ok {
		return nil, invalid
	}
	expected, err := requiredPolicyRevision(r)
	if err != nil {
		return nil, err
	}
	policy, err := s.Commerce.UpdateForwardPolicy(commerce.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"), r.PathValue("id"), expected, input)
	if err == nil {
		setPolicyETag(r.w, policy)
	}
	return policy, err
}

func (s *server) updateSubscriptionAccessPolicy(r *request) (any, error) {
	var body accessPolicyBody
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	input, ok := body.input()
	if !ok {
		return nil, invalid
	}
	expected, err := requiredPolicyRevision(r)
	if err != nil {
		return nil, err
	}
	policy, err := s.Subscription.UpdateAccessPolicy(subscription.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("project"), r.Header.Get("Idempotency-Key"), r.PathValue("id"), expected, input)
	if err == nil {
		setPolicyETag(r.w, policy)
	}
	return policy, err
}
