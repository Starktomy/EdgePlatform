package httpapi

import "edge.local/platform/apps/api/internal/commerce"

func (s *server) configureRenewalMandate(r *request) (any, error) {
	var body struct {
		ChannelID        string `json:"channel_id"`
		PaymentMethodRef string `json:"payment_method_ref"`
		PriceID          string `json:"price_id"`
		MaxMinor         string `json:"max_minor"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	maxMinor, err := parseMinorAmount(body.MaxMinor)
	if err != nil {
		return nil, err
	}
	return s.Commerce.ConfigureRenewalMandate(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("org"), r.PathValue("id"),
		r.Header.Get("Idempotency-Key"), body.ChannelID, body.PaymentMethodRef, body.PriceID, maxMinor)
}

func (s *server) setContractAutoRenew(r *request) (any, error) {
	var body struct {
		AutoRenew *bool  `json:"auto_renew"`
		MandateID string `json:"mandate_id"`
	}
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	if body.AutoRenew == nil {
		return nil, commerce.ErrInvalid
	}
	return s.Commerce.SetAutoRenew(commerce.WithRequestID(r.Context(), r.requestID), r.principal.ID, r.PathValue("org"), r.PathValue("id"),
		*body.AutoRenew, body.MandateID, r.Header.Get("Idempotency-Key"))
}
