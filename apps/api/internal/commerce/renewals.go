package commerce

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Service) RenewContractQuote(ctx context.Context, userID, orgID, contractID, key, priceID string) (Quote, error) {
	if !validID(contractID) || !validID(priceID) || !validKey(key) {
		return Quote{}, ErrInvalid
	}
	tx, _, err := s.begin(ctx, userID, orgID, false, true)
	if err != nil {
		return Quote{}, err
	}
	var project string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(c.project_id)) FROM contracts c
 JOIN projects p ON p.id=c.project_id AND p.org_id=?
 WHERE c.id=UNHEX(?) AND c.state='active' AND c.valid_until>UTC_TIMESTAMP(6)`, mustHexStrict(orgID), contractID).Scan(&project)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Rollback()
		return Quote{}, ErrNotFound
	}
	if err != nil {
		_ = tx.Rollback()
		return Quote{}, err
	}
	_ = tx.Rollback()
	return s.Quote(ctx, userID, orgID, key, QuoteInput{ProjectID: project, Currency: "CNY", Items: []QuoteItem{{
		PriceID: priceID, Quantity: 1, ContractID: contractID,
	}}})
}
