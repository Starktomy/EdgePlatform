package httpapi

import (
	"strconv"
	"strings"

	"edge.local/platform/apps/api/internal/commerce"
)

func (s *server) adminReconciliations(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Reconciliation, error) {
		return s.Commerce.ReconciliationsPage(r.Context(), r.principal.ID, after, limit)
	}, func(item commerce.Reconciliation) string { return item.ID })
}

func (s *server) adminCreateReconciliation(r *request) (any, error) {
	var body struct {
		MerchantID    string `json:"merchant_id"`
		BusinessDay   string `json:"business_day"`
		Currency      string `json:"currency"`
		ReportedMinor string `json:"reported_minor"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if strings.TrimSpace(body.Currency) != body.Currency || strings.TrimSpace(body.BusinessDay) != body.BusinessDay {
		return nil, invalid
	}
	amount, err := strconv.ParseInt(body.ReportedMinor, 10, 64)
	if err != nil || strconv.FormatInt(amount, 10) != body.ReportedMinor {
		return nil, invalid
	}
	return s.Commerce.ReconcilePaymentChannel(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.Header.Get("Idempotency-Key"),
		body.MerchantID, body.BusinessDay, body.Currency, amount)
}
