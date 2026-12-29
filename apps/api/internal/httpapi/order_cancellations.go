package httpapi

import (
	"errors"

	"edge.local/platform/apps/api/internal/commerce"
)

func (s *server) cancelOrder(r *request) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	id, err := s.Commerce.CancelOrder(commerce.WithRequestID(r.Context(), r.requestID),
		r.principal.ID, r.PathValue("org"), r.Header.Get("Idempotency-Key"), r.PathValue("id"), body.Reason)
	if errors.Is(err, commerce.ErrPaymentPending) {
		return nil, problem{409, "payment_pending", "订单存在待确认或进行中的支付请求，暂时不能取消"}
	}
	return receipt(r, id, "cancelled"), err
}
