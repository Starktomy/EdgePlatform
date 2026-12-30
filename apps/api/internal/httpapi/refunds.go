package httpapi

import (
	"slices"
	"strconv"
	"strings"

	"edge.local/platform/apps/api/internal/commerce"
)

func financeStaff(fn operation) operation {
	return func(r *request) (any, error) {
		if !slices.Contains(r.principal.Roles, "finance") {
			return nil, forbidden
		}
		return fn(r)
	}
}

func parseMinorAmount(raw string) (int64, error) {
	amount, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || amount <= 0 || strconv.FormatInt(amount, 10) != raw {
		return 0, invalid
	}
	return amount, nil
}

func (s *server) refunds(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Refund, error) {
		return s.Commerce.RefundsPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(refund commerce.Refund) string { return refund.ID })
}

func (s *server) requestRefund(r *request) (any, error) {
	var body struct {
		AmountMinor string `json:"amount_minor"`
		Reason      string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	amount, err := parseMinorAmount(body.AmountMinor)
	if err != nil {
		return nil, err
	}
	return s.Commerce.RequestRefund(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("org"), r.PathValue("id"),
		r.Header.Get("Idempotency-Key"), amount, body.Reason)
}

func (s *server) adminRefunds(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Refund, error) {
		return s.Commerce.AdminRefundsPage(r.Context(), r.principal.ID, after, limit)
	}, func(refund commerce.Refund) string { return refund.ID })
}

func (s *server) adminCreateRefund(r *request) (any, error) {
	var body struct {
		PaymentID   string `json:"payment_id"`
		AmountMinor string `json:"amount_minor"`
		Reason      string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	amount, err := parseMinorAmount(body.AmountMinor)
	if err != nil {
		return nil, err
	}
	return s.Commerce.AdminCreateRefund(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"),
		body.PaymentID, amount, body.Reason)
}

func (s *server) adminReviewRefund(r *request) (any, error) {
	var body struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Commerce.ReviewRefund(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"),
		r.PathValue("id"), body.Decision, body.Reason)
}

func (s *server) adminSubmitRefund(r *request) (any, error) {
	var body struct{}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Commerce.SubmitRefund(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("id"), r.Header.Get("Idempotency-Key"))
}

func (s *server) adminPaymentChannels(r *request) (any, error) {
	items, err := s.Commerce.PaymentChannels(r.Context(), r.principal.ID)
	if err != nil {
		return nil, err
	}
	return page(s, r, items)
}

func (s *server) adminCreatePaymentChannel(r *request) (any, error) {
	var body struct {
		Method     string `json:"method"`
		AccountKey string `json:"account_key"`
		SigningRef string `json:"signing_ref"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if strings.TrimSpace(body.Method) != body.Method || strings.TrimSpace(body.AccountKey) != body.AccountKey ||
		strings.TrimSpace(body.SigningRef) != body.SigningRef {
		return nil, invalid
	}
	return s.Commerce.CreatePaymentChannel(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"),
		body.Method, body.AccountKey, body.SigningRef)
}
