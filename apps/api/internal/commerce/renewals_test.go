package commerce

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestInvalidRenewalReleasesTransaction(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.db.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	_, err := f.Quote(ctx, f.actor, f.org, newID(), QuoteInput{ProjectID: f.project, Currency: "CNY",
		Items: []QuoteItem{{PriceID: f.items[0].PriceID, ContractID: newID(), Quantity: 1}}})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing contract: %v", err)
	}
	if err := f.db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestRenewalRechecksContractAndReplaysRevocation(t *testing.T) {
	f := newFulfillmentFixture(t)
	f.items = f.items[:1]
	f.items[0].Quantity = 1
	f.paid()
	f.process(true)
	f.exec("UPDATE contracts SET valid_until=UTC_TIMESTAMP(6)+INTERVAL 1 MONTH")
	var contract string
	if err := f.db.QueryRowContext(f.ctx, "SELECT LOWER(HEX(id)) FROM contracts").Scan(&contract); err != nil {
		t.Fatal(err)
	}
	add := func() {
		f.exec(`INSERT INTO renewal_mandates(id,contract_id,payment_ref,max_minor,currency,next_due_at)
 VALUES(UNHEX(?),UNHEX(?),'{}',1000,'CNY',UTC_TIMESTAMP(6))`, newID(), contract)
	}
	add()
	for i := range 2 {
		got, err := f.SetAutoRenew(f.ctx, f.actor, f.org, contract, false, "", "disable")
		if err != nil || got.AutoRenew || got.ContractID != contract {
			t.Fatalf("disable replay: %+v %v", got, err)
		}
		if i == 0 {
			add()
		}
	}
	f.count(1, "SELECT COUNT(*) FROM renewal_mandates WHERE revoked_at IS NULL")
	if _, err := f.SetAutoRenew(f.ctx, f.actor, f.org, contract, true, "", "disable"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused key: %v", err)
	}
	q, err := f.RenewContractQuote(f.ctx, f.actor, f.org, contract, newID(), f.items[0].PriceID)
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE contracts SET state='cancelled'")
	if _, err = f.Place(f.ctx, f.actor, f.org, newID(), q.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("renewal after cancellation: %v", err)
	}
}
