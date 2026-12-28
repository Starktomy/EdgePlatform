package commerce

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// CheckoutSandbox simulates a successful local merchant. There is deliberately
// no HTTP endpoint accepting a user-supplied event, payment result or total.
// Event and transaction IDs are stable across a timeout and a client retry.
func (s *Service) CheckoutSandbox(ctx context.Context, userID, orgID, orderID, methodID, key string) (Attempt, error) {
	return s.StartHostedCheckout(ctx, userID, orgID, orderID, methodID, key, true)
}

func (s *Service) CheckoutSandboxAttempt(ctx context.Context, a Attempt) (Attempt, error) {
	if a.State == "succeeded" {
		return a, nil
	}
	if a.State != "pending" {
		return Attempt{}, ErrConflict
	}
	id := func(kind string) string {
		digest := sha256.Sum256([]byte("local/" + kind + "/" + a.ID))
		return hex.EncodeToString(digest[:16])
	}
	_, err := s.BookSandbox(ctx, PaymentEvent{
		MethodID: a.MethodID, AttemptID: a.ID, OrderID: a.OrderID,
		EventID: id("event"), TransactionID: id("transaction"),
		AmountMinor: a.AmountMinor, Currency: a.Currency,
	})
	if err != nil {
		return Attempt{}, err
	}
	a.State = "succeeded"
	return a, nil
}
