package commerce

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
)

// Both catalog and checkout use the same publication window and sale rules.
// A regional publication may overlap another, hence the explicit de-duplication.
const pricedPlans = ` FROM prices pr
 JOIN plan_versions v ON v.id=pr.plan_version
 JOIN products p ON p.id=v.product_id
 JOIN plan_items item ON item.plan_version=v.id `

const monthlyPrice = `pr.period_key='month' AND pr.amount_minor>0 AND pr.currency='CNY'`

const published = pricedPlans + `JOIN catalog_publications pub ON pub.plan_version=v.id
 WHERE p.state='published' AND ` + monthlyPrice + `
 AND pub.starts_at<=UTC_TIMESTAMP(6) AND (pub.ends_at IS NULL OR pub.ends_at>UTC_TIMESTAMP(6))`

// Page plan versions before expanding their prices and products. Overlapping
// publication windows and multi-line bundles cannot split a plan across pages.
func (s *Service) CatalogPage(ctx context.Context, search, after string, limit int) ([]Plan, error) {
	if !validDirectoryPage(search, after, limit) {
		return nil, ErrInvalid
	}
	rows, e := s.db.QueryContext(ctx, `WITH visible AS (
 SELECT DISTINCT p.sort_order,v.id`+published+`
 AND (?='' OR LOCATE(LOWER(?),LOWER(p.name))>0)
 AND (?='' OR (p.sort_order,v.id)>(SELECT a.sort_order,x.id FROM plan_versions x JOIN products a ON a.id=x.product_id WHERE x.id=UNHEX(?)))
 ORDER BY p.sort_order,v.id LIMIT ?)
 SELECT LOWER(HEX(v.id)),p.name,v.revision,
 COALESCE(MAX(JSON_VALUE(v.terms,'$.summary')),''),GROUP_CONCAT(DISTINCT item.kind ORDER BY item.kind), LOWER(HEX(pr.id)),pr.period_key,pr.currency,pr.amount_minor`+
		pricedPlans+`JOIN visible page ON page.id=v.id WHERE `+monthlyPrice+`
 GROUP BY p.sort_order,v.id,p.name,v.revision,pr.id,pr.period_key,pr.currency,pr.amount_minor
 ORDER BY p.sort_order,v.id,pr.amount_minor,pr.id`, search, search, after, after, limit+1)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	plans := make([]Plan, 0)
	for rows.Next() {
		var plan Plan
		var kinds string
		var price Price
		if e := rows.Scan(&plan.ID, &plan.Name, &plan.Revision, &plan.Summary, &kinds, &price.ID, &price.PeriodKey, &price.Currency, &price.AmountMinor); e != nil {
			return nil, e
		}
		if len(plans) == 0 || plans[len(plans)-1].ID != plan.ID {
			plan.Products = strings.Split(kinds, ",")
			plans = append(plans, plan)
		}
		prev := &plans[len(plans)-1]
		prev.Prices = append(prev.Prices, price)
	}
	return plans, rows.Err()
}

type line struct {
	PriceID     string `json:"price_id"`
	ContractID  string `json:"contract_id,omitempty"`
	PlanVersion string `json:"plan_version"`
	Contents    string `json:"plan_digest"`
	Name        string `json:"name"`
	Period      string `json:"period"`
	Unit        uint64 `json:"unit_minor,string"`
	Quantity    uint32 `json:"quantity"`
}

// fetchLines takes a consistent read lock on all sale inputs while persisting
// the quote/order. Rebuilding this snapshot at checkout detects any stale price.
func fetchLines(ctx context.Context, tx *sql.Tx, items []QuoteItem) ([]line, error) {
	args := make([]any, len(items))
	for i, v := range items {
		args[i] = v.PriceID
	}
	source := published
	if len(items) == 1 && items[0].ContractID != "" {
		// Renewals retain the contract's original version when new sales move
		// to a later version. Quote checks the scoped active contract and
		// Place locks it again before accepting the renewal.
		source = pricedPlans + ` WHERE p.state IN ('published','hidden') AND ` + monthlyPrice
	}
	rows, e := tx.QueryContext(ctx, `SELECT LOWER(HEX(pr.id)),LOWER(HEX(v.id)),p.name,pr.period_key,pr.amount_minor`+source+
		` AND pr.id IN (`+strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(items)), ",")+`) ORDER BY pr.id LOCK IN SHARE MODE`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	prices := make(map[string]line, len(items))
	for rows.Next() {
		var l line
		if e := rows.Scan(&l.PriceID, &l.PlanVersion, &l.Name, &l.Period, &l.Unit); e != nil {
			return nil, e
		}
		prices[l.PriceID] = l
	}
	if e := rows.Err(); e != nil {
		return nil, e
	}
	result := make([]line, len(items))
	for i, item := range items {
		l, ok := prices[item.PriceID]
		if !ok {
			return nil, ErrNotFound
		}
		l.Quantity = item.Quantity
		l.ContractID = item.ContractID
		result[i] = l
	}
	plans, err := planContents(ctx, tx, result)
	if err != nil {
		return nil, err
	}
	for i, l := range result {
		plan := plans[l.PlanVersion]
		if plan.grants == 0 {
			return nil, ErrNotFound
		}
		result[i].Contents = plan.digest
	}
	return result, nil
}

func fixtureID(kind, table string) []byte {
	digest := sha256.Sum256([]byte("edge/development/v1/" + kind + "/" + table))
	return digest[:16]
}

// SeedCatalog is a development-only opt-in operation. A repeat run never
// overwrites prices, publication periods or status changed by an operator.
func (s *Service) SeedCatalog(ctx context.Context) error {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	fixtures := []struct {
		kind, name string
		amount     uint64
	}{
		{"subscription", "订阅代理", 2900}, {"forward", "HTTP / SOCKS5 代理", 4900}, {"cdn", "CDN 加速", 6900},
	}
	for i, v := range fixtures {
		p, version := fixtureID(v.kind, "product"), fixtureID(v.kind, "version")
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO products (id,name,state,sort_order,created_at) VALUES (?,?,'published',?,UTC_TIMESTAMP(6)) ON DUPLICATE KEY UPDATE id=id`, []any{p, v.name, i}},
			{`INSERT INTO plan_versions (id,product_id,revision,terms) VALUES (?,?,1,'{"development":true}') ON DUPLICATE KEY UPDATE id=id`, []any{version, p}},
			{`INSERT INTO plan_items (plan_version,line_no,kind,policy) VALUES (?,1,?,'{}') ON DUPLICATE KEY UPDATE line_no=line_no`, []any{version, v.kind}},
			{`INSERT INTO prices (id,plan_version,period_key,currency,amount_minor,reset_rule) VALUES (?,?,'month','CNY',?,'monthly') ON DUPLICATE KEY UPDATE id=id`, []any{fixtureID(v.kind, "price"), version, v.amount}},
			{`INSERT INTO catalog_publications (id,plan_version,region,starts_at,ends_at) VALUES (?,?,'global',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6)+INTERVAL 1 YEAR) ON DUPLICATE KEY UPDATE id=id`, []any{fixtureID(v.kind, "publication"), version}},
		} {
			if _, e := tx.ExecContext(ctx, stmt.sql, stmt.args...); e != nil {
				return e
			}
		}
	}
	return tx.Commit()
}

// Published plan versions should be immutable. Bind the actual terms and
// individual grants as well, so an edited version cannot silently change
// what the customer receives between quotation, booking and fulfillment.
type planContent struct {
	digest string
	grants int64
}

func planContents(ctx context.Context, tx *sql.Tx, lines []line) (map[string]planContent, error) {
	plans := make(map[string]planContent)
	args := make([]any, 0, len(lines))
	for _, l := range lines {
		if _, exists := plans[l.PlanVersion]; !exists {
			plans[l.PlanVersion] = planContent{}
			args = append(args, l.PlanVersion)
		}
	}
	if len(args) == 0 || len(args) > maxUnits {
		return nil, ErrInvalid
	}
	ids := strings.TrimSuffix(strings.Repeat("UNHEX(?),", len(args)), ",")
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(v.id)),SHA2(v.terms,256),i.line_no,i.kind,SHA2(i.policy,256)
 FROM plan_versions v JOIN plan_items i ON i.plan_version=v.id
 WHERE v.id IN (`+ids+`) ORDER BY v.id,i.line_no LOCK IN SHARE MODE`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var prev string
	var h hash.Hash
	for rows.Next() {
		var id, terms, kind, policy string
		var no uint32
		if err := rows.Scan(&id, &terms, &no, &kind, &policy); err != nil {
			return nil, err
		}
		if prev != id {
			prev = id
			h = sha256.New()
			fmt.Fprintf(h, "%s\n%s\n", id, terms)
		}
		fmt.Fprintf(h, "%d\n%s\n%s\n", no, kind, policy)
		plans[id] = planContent{digest: hex.EncodeToString(h.Sum(nil)), grants: plans[id].grants + 1}
	}
	return plans, rows.Err()
}
