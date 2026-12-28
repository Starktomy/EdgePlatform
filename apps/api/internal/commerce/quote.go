package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

const maxUnits = 512

type snapshot struct {
	Actor     string `json:"actor_id"`
	ProjectID string `json:"project_id"`
	Lines     []line `json:"lines"`
}

func validKey(key string) bool {
	if len(key) == 0 || len(key) > 96 {
		return false
	}
	for _, c := range key {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

func validItems(items []QuoteItem) bool {
	if len(items) == 0 || len(items) > maxUnits {
		return false
	}
	renewal := items[0].ContractID != ""
	if renewal && (len(items) != 1 || items[0].Quantity != 1 || !validID(items[0].ContractID)) {
		return false
	}
	left := uint32(maxUnits)
	for _, item := range items {
		if !validID(item.PriceID) || (item.ContractID != "") != renewal || item.Quantity == 0 || item.Quantity > left {
			return false
		}
		left -= item.Quantity
	}
	return true
}

func sum(lines []line) (uint64, error) {
	var total uint64
	for _, l := range lines {
		if l.Quantity == 0 || l.Unit > (math.MaxInt64-total)/uint64(l.Quantity) {
			return 0, ErrInvalid
		}
		total += l.Unit * uint64(l.Quantity)
	}
	return total, nil
}

func render(id string, expires time.Time, amount uint64, lines []line) Quote {
	q := Quote{ID: id, ExpiresAt: expires.UTC(), Currency: "CNY", AmountMinor: strconv.FormatUint(amount, 10)}
	for _, l := range lines {
		sub := l.Unit * uint64(l.Quantity)
		q.Breakdown = append(q.Breakdown, fmt.Sprintf("%s × %d · CNY %d.%02d", l.Name, l.Quantity, sub/100, sub%100))
	}
	return q
}

func (s *Service) Quote(ctx context.Context, userID, orgID, key string, in QuoteInput) (Quote, error) {
	if !validKey(key) || !validID(in.ProjectID) || !validItems(in.Items) || in.Currency != "CNY" || in.Coupon != "" || in.UseBalance {
		return Quote{}, ErrInvalid
	}
	tx, _, e := s.begin(ctx, userID, orgID, true, true)
	if e != nil {
		return Quote{}, e
	}
	renewalPlan := ""
	if in.Items[0].ContractID != "" {
		var state string
		var current bool
		e = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(plan_version)),state,COALESCE(valid_until>UTC_TIMESTAMP(6),FALSE)
 FROM contracts WHERE id=UNHEX(?) AND project_id=UNHEX(?) LOCK IN SHARE MODE`,
			in.Items[0].ContractID, in.ProjectID).Scan(&renewalPlan, &state, &current)
		if errors.Is(e, sql.ErrNoRows) {
			return Quote{}, ErrNotFound
		}
		if e != nil {
			return Quote{}, e
		}
		if state != "active" || !current {
			return Quote{}, ErrConflict
		}
	}
	defer tx.Rollback()
	var present int
	e = tx.QueryRowContext(ctx, `SELECT 1 FROM projects WHERE org_id=UNHEX(?) AND id=UNHEX(?) LOCK IN SHARE MODE`, orgID, in.ProjectID).Scan(&present)
	if errors.Is(e, sql.ErrNoRows) {
		return Quote{}, ErrNotFound
	}
	if e != nil {
		return Quote{}, e
	}

	request, e := json.Marshal(in)
	if e != nil {
		return Quote{}, e
	}
	digest := sha256.Sum256(request)
	var prior []byte
	var id string
	e = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(?) AND action_key='quote.create' AND client_key=? FOR UPDATE`, userID, orgID, key).Scan(&prior, &id)
	if e == nil {
		if !bytes.Equal(prior, digest[:]) {
			return Quote{}, ErrConflict
		}
		q, _, _, e := loadQuote(ctx, tx, userID, orgID, id)
		return q, e
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return Quote{}, e
	}

	lines, e := fetchLines(ctx, tx, in.Items)
	if e != nil {
		return Quote{}, e
	}
	if renewalPlan != "" && lines[0].PlanVersion != renewalPlan {
		return Quote{}, ErrConflict
	}
	amount, e := sum(lines)
	if e != nil {
		return Quote{}, e
	}
	raw, e := json.Marshal(snapshot{Actor: userID, ProjectID: in.ProjectID, Lines: lines})
	if e != nil {
		return Quote{}, e
	}
	hash := sha256.Sum256(raw)
	id = newID()
	_, e = tx.ExecContext(ctx, `INSERT INTO quotes(id,org_id,project_id,quote_digest,snapshot,currency,amount_minor,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),?,?,'CNY',?,UTC_TIMESTAMP(6)+INTERVAL 15 MINUTE)`, id, orgID, in.ProjectID, hash[:], raw, amount)
	if e != nil {
		return Quote{}, e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(?),'quote.create',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`, newID(), userID, orgID, key, digest[:], id)
	if e != nil {
		return Quote{}, e
	}
	q, _, _, e := loadQuote(ctx, tx, userID, orgID, id)
	if e != nil {
		return Quote{}, e
	}
	if e := tx.Commit(); e != nil {
		return Quote{}, e
	}
	return q, nil
}

// loadQuote also serializes different checkout keys targeting the same quote.
// Read the timestamp numerically so a session's local time zone cannot affect it.
func loadQuote(ctx context.Context, tx *sql.Tx, userID, orgID, id string) (Quote, snapshot, []byte, error) {
	var raw, stored []byte
	var project, currency string
	var micros int64
	var amount uint64
	var expired bool
	e := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(project_id)),quote_digest,snapshot,currency,amount_minor,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01',expires_at),expires_at<=UTC_TIMESTAMP(6)
 FROM quotes WHERE org_id=UNHEX(?) AND id=UNHEX(?) FOR UPDATE`, orgID, id).Scan(&project, &stored, &raw, &currency, &amount, &micros, &expired)
	if errors.Is(e, sql.ErrNoRows) {
		e = ErrNotFound
	}
	if e != nil {
		return Quote{}, snapshot{}, nil, e
	}
	var snap snapshot
	// Native JSON columns may reorder object fields and change whitespace.
	// Compare the same typed representation used when creating the quote.
	if json.Unmarshal(raw, &snap) != nil || snap.ProjectID != project || currency != "CNY" || len(snap.Lines) == 0 {
		return Quote{}, snapshot{}, nil, ErrConflict
	}
	raw, e = json.Marshal(snap)
	hash := sha256.Sum256(raw)
	if e != nil || !bytes.Equal(hash[:], stored) {
		return Quote{}, snapshot{}, nil, ErrConflict
	}
	if snap.Actor != userID {
		return Quote{}, snapshot{}, nil, ErrNotFound
	}
	if expired {
		return Quote{}, snapshot{}, nil, ErrExpired
	}
	expected, e := sum(snap.Lines)
	if e != nil || expected != amount {
		return Quote{}, snapshot{}, nil, ErrConflict
	}
	return render(id, time.UnixMicro(micros), amount, snap.Lines), snap, raw, nil
}
