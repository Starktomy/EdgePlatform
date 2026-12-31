package httpapi

import (
	"errors"
	"io"
	"net/http"

	"edge.local/platform/apps/api/internal/authorization"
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
	attempt, err := s.Commerce.StartHostedCheckout(ctx, r.principal.ID, r.PathValue("org"), r.PathValue("id"),
		body.MethodID, r.Header.Get("Idempotency-Key"), s.SandboxCheckout)
	if errors.Is(err, commerce.ErrPaymentPending) {
		return nil, problem{409, "payment_pending", "支付结果待核对，请刷新订单或联系客服。请勿重复付款。"}
	}
	if errors.Is(err, commerce.ErrExpired) {
		return nil, problem{409, "checkout_expired", "本次付款会话已过期，请重新发起"}
	}
	if err != nil {
		return nil, err
	}
	result := map[string]string{"id": attempt.ID, "state": attempt.State, "provider": attempt.Provider}
	if attempt.CheckoutURL != "" {
		result["payment_url"] = attempt.CheckoutURL
	}
	return result, nil
}

func (s *server) paymentWebhook(r *request) (any, error) {
	if !s.Commerce.Ready() {
		return nil, commerce.ErrNotFound
	}
	const maxBody = 256 << 10
	payload, err := io.ReadAll(http.MaxBytesReader(r.w, r.Body, maxBody+1))
	if err != nil || len(payload) > maxBody {
		return nil, problem{413, "body_too_large", "回调内容过大"}
	}
	paymentID, err := s.Commerce.HandlePaymentWebhook(commerce.WithRequestID(r.Context(), r.requestID), r.PathValue("channel"), payload, r.Header.Get("Stripe-Signature"))
	if errors.Is(err, commerce.ErrDenied) {
		return nil, problem{401, "invalid_webhook_signature", "回调签名无效"}
	}
	if err != nil {
		return nil, err
	}
	if paymentID == "" {
		return map[string]string{"status": "accepted"}, nil
	}
	return map[string]string{"payment_id": paymentID, "status": "accepted"}, nil
}

func (s *server) contracts(r *request) (any, error) {
	return rowPage(s, r, func(after string, limit int) ([]commerce.Contract, error) {
		return s.Commerce.ContractsPage(r.Context(), r.principal.ID, r.PathValue("org"), after, limit)
	}, func(c commerce.Contract) string { return c.ID })
}

func (s *server) renewContract(r *request) (any, error) {
	var body struct {
		PriceID string `json:"price_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return s.Commerce.RenewContractQuote(r.Context(), r.principal.ID, r.PathValue("org"), r.PathValue("id"),
		r.Header.Get("Idempotency-Key"), body.PriceID)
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
	if !authorization.Finance.Allows(r.principal.Roles) {
		return nil, forbidden
	}
	return rowPage(s, r, func(after string, limit int) ([]commerce.PaymentRecord, error) {
		return s.Commerce.AdminPaymentsPage(r.Context(), after, limit)
	}, func(v commerce.PaymentRecord) string { return v.ID })
}
