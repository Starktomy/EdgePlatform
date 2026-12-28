package httpapi

import (
	"errors"
	"slices"

	"edge.local/platform/apps/api/internal/commerce"
)

func (s *server) paymentMethods(r *request) (any, error) {
	items, err := s.Commerce.PaymentMethods(r.Context(), r.principal.ID, r.PathValue("org"))
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) checkout(r *request) (any, error) {
	var body struct {
		MethodID string `json:"method_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	ctx := commerce.WithRequestID(r.Context(), r.requestID)
	attempt, err := s.Commerce.CheckoutSandbox(ctx, r.principal.ID, r.PathValue("org"), r.PathValue("id"), body.MethodID, r.Header.Get("Idempotency-Key"))
	if errors.Is(err, commerce.ErrExpired) {
		return nil, problem{409, "checkout_expired", "本次模拟付款已过期，请重新发起"}
	}
	if err != nil {
		return nil, err
	}
	return map[string]string{"id": attempt.ID, "state": attempt.State}, nil
}

func (s *server) contracts(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Contract, error) {
		return s.Commerce.ContractsPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(c commerce.Contract) string { return c.ID })
}

func (s *server) transactions(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Transaction, error) {
		return s.Commerce.TransactionsPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(v commerce.Transaction) string { return v.ID })
}

func (s *server) rights(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Right, error) {
		return s.Commerce.RightsPage(r.Context(), r.principal.ID, r.PathValue("project"), after, limit)
	}, func(v commerce.Right) string { return v.ID })
}

func (s *server) adminPayments(r *request) (any, error) {
	if !slices.Contains(r.principal.Roles, "finance") {
		return nil, forbidden
	}
	return rowPage(s, r, func(after string, limit int) ([]commerce.PaymentRecord, error) {
		return s.Commerce.AdminPaymentsPage(r.Context(), after, limit)
	}, func(v commerce.PaymentRecord) string { return v.ID })
}
