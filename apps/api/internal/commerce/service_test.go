package commerce

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestQuoteBounds(t *testing.T) {
	id := newID()
	if !validID(id) || validID(strings.Repeat("F", 32)) || validID("abcdef") || validID(strings.Repeat("z", 32)) {
		t.Fatal("expected a canonical 16-byte hex ID")
	}
	if !validKey("abc-123") || validKey("") || validKey("embedded space") || validKey(strings.Repeat("a", 97)) || validKey("x\n") {
		t.Fatal("key validation")
	}
	for _, items := range [][]QuoteItem{
		nil, {{PriceID: id}}, {{PriceID: "bad-id", Quantity: 1}},
		{{PriceID: id, Quantity: 1, ContractID: id}, {PriceID: id, Quantity: 1, ContractID: id}},
		{{PriceID: id, Quantity: maxUnits}, {PriceID: id, Quantity: 1}}, {{PriceID: id, Quantity: math.MaxUint32}},
	} {
		if validItems(items) {
			t.Errorf("invalid items %+v accepted", items)
		}
	}
	if !validItems([]QuoteItem{{PriceID: id, Quantity: maxUnits}}) {
		t.Fatal("max quantity denied")
	}
	if !validItems([]QuoteItem{{PriceID: id, Quantity: 1, ContractID: id}}) {
		t.Fatal("single-contract renewal syntax denied")
	}
	for _, role := range []string{"member", "staff", "viewer", "support", ""} {
		if canBill(role) {
			t.Errorf("unauthorized role %q", role)
		}
	}
}

func TestIntegerMoney(t *testing.T) {
	lines := []line{{Name: "test", Unit: 1001, Quantity: 3}, {Name: "other", Unit: 100, Quantity: 1}}
	amount, e := sum(lines)
	if e != nil || amount != 3103 {
		t.Fatalf("sum=%d err=%v", amount, e)
	}
	quote := render(newID(), time.Now(), amount, lines)
	if quote.AmountMinor != "3103" || len(quote.Breakdown) != 2 || !strings.Contains(quote.Breakdown[0], "30.03") {
		t.Fatalf("quote: %+v", quote)
	}
	body, e := json.Marshal(quote)
	if e != nil || !strings.Contains(string(body), `"amount_minor":"3103"`) {
		t.Errorf("bad payload %q %v", body, e)
	}
	for _, items := range [][]line{
		{{Unit: math.MaxUint64, Quantity: 2}},
		{{Unit: math.MaxInt64, Quantity: 1}, {Unit: 1, Quantity: 1}},
		{{Unit: 1, Quantity: 0}},
	} {
		if _, e := sum(items); !errors.Is(e, ErrInvalid) {
			t.Errorf("overflow or invalid quantity accepted %v", items)
		}
	}
}

func TestPageBounds(t *testing.T) {
	if !validPage("", 1) || !validPage(newID(), 100) {
		t.Fatal("valid cursor or size rejected")
	}
	s := New(nil)
	for _, p := range []struct {
		after string
		limit int
	}{{"", 0}, {"", -1}, {"", 101}, {"garbage", 5}, {strings.Repeat("F", 32), 1}} {
		if _, e := s.AdminOrdersPage(t.Context(), p.after, p.limit); !errors.Is(e, ErrInvalid) {
			t.Errorf("admin page %+v: %v", p, e)
		}
		if _, e := s.OrdersPage(t.Context(), newID(), newID(), p.after, p.limit); !errors.Is(e, ErrInvalid) {
			t.Errorf("customer page %+v: %v", p, e)
		}
	}
}

func TestAuditRequestID(t *testing.T) {
	id := newID()
	if auditRequestID(WithRequestID(t.Context(), id)) != id {
		t.Fatal("lost request ID")
	}
	if !validID(auditRequestID(t.Context())) || !validID(auditRequestID(WithRequestID(t.Context(), "bad"))) {
		t.Fatal("missing fallback audit ID")
	}
}
