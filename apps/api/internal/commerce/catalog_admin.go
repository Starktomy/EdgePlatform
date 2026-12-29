package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"edge.local/platform/apps/api/internal/lifecycle"
)

var ErrCatalogRevision = errors.New("catalog revision changed")

type CatalogProduct struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	SortOrder uint32 `json:"sort_order"`
	State     string `json:"state"`
	Revision  uint64 `json:"revision,string"`
}

type ProductInput struct {
	Name      string `json:"name"`
	SortOrder uint32 `json:"sort_order"`
}

type VersionInput struct {
	Products    []string `json:"products"`
	AmountMinor string   `json:"amount_minor"`
	Summary     string   `json:"summary,omitempty"`
}

type PublicationInput struct {
	VersionID string `json:"version_id"`
	Action    string `json:"action"`
}

type CatalogVersion struct {
	Plan
	Published bool `json:"published"`
}

func (s *Service) catalogTx(ctx context.Context, actor string, write bool) (*sql.Tx, error) {
	if !validID(actor) {
		return nil, ErrDenied
	}
	var opts *sql.TxOptions
	if write {
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	query := `SELECT 1 FROM staff_roles r JOIN identities i ON i.id=r.identity_id AND i.audience=r.audience
 WHERE r.identity_id=UNHEX(?) AND r.audience='staff' AND r.role_key='catalog'
 AND r.scope_id=UNHEX(REPEAT('00',16)) AND i.state='active'
 AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))`
	// This row serializes retries of a staff member's first request even
	// when no product or idempotency record exists yet.
	if write {
		query += " FOR UPDATE"
	}
	var ok int
	err = tx.QueryRowContext(ctx, query, actor).Scan(&ok)
	if err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrDenied
		}
		return nil, err
	}
	return tx, nil
}

const productFields = `SELECT LOWER(HEX(id)),name,sort_order,state,catalog_revision FROM products`

func (s *Service) Product(ctx context.Context, actor, id string) (CatalogProduct, error) {
	if !validID(id) {
		return CatalogProduct{}, ErrInvalid
	}
	tx, err := s.catalogTx(ctx, actor, false)
	if err != nil {
		return CatalogProduct{}, err
	}
	defer tx.Rollback()
	var item CatalogProduct
	err = tx.QueryRowContext(ctx, productFields+" WHERE id=UNHEX(?)", id).Scan(&item.ID, &item.Name, &item.SortOrder, &item.State, &item.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return CatalogProduct{}, ErrNotFound
	}
	return item, err
}

func (s *Service) ProductsPage(ctx context.Context, actor, after string, limit int) ([]CatalogProduct, error) {
	if !validPage(after, limit) {
		return nil, ErrInvalid
	}
	tx, err := s.catalogTx(ctx, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, productFields+` WHERE (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, after, after, limit+1)
	return collectRows(rows, err, func(p *CatalogProduct) []any { return []any{&p.ID, &p.Name, &p.SortOrder, &p.State, &p.Revision} })
}

func (s *Service) VersionsPage(ctx context.Context, actor, product, after string, limit int) ([]CatalogVersion, error) {
	if !validID(product) || limit < 1 || limit > 100 {
		return nil, ErrInvalid
	}
	var cursor uint64
	if after != "" {
		n, err := strconv.ParseUint(after, 10, 64)
		if err != nil || n == 0 {
			return nil, ErrInvalid
		}
		cursor = n
	}
	tx, err := s.catalogTx(ctx, actor, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var ok int
	err = tx.QueryRowContext(ctx, "SELECT 1 FROM products WHERE id=UNHEX(?)", product).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(v.id)),p.name,v.revision,
 COALESCE(JSON_VALUE(v.terms,'$.summary'),''),
 (SELECT GROUP_CONCAT(i.kind ORDER BY i.line_no) FROM plan_items i WHERE i.plan_version=v.id),
 LOWER(HEX(pr.id)),pr.period_key,pr.currency,pr.amount_minor,
 p.state='published' AND EXISTS(SELECT 1 FROM catalog_publications pub WHERE pub.plan_version=v.id
 AND pub.starts_at<=UTC_TIMESTAMP(6) AND (pub.ends_at IS NULL OR pub.ends_at>UTC_TIMESTAMP(6)))
 FROM plan_versions v JOIN products p ON p.id=v.product_id JOIN prices pr ON pr.plan_version=v.id
 WHERE v.product_id=UNHEX(?) AND (?=0 OR v.revision<?) AND `+monthlyPrice+
		" ORDER BY v.revision DESC LIMIT ?", product, cursor, cursor, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]CatalogVersion, 0, limit+1)
	for rows.Next() {
		var v CatalogVersion
		var kinds string
		var price Price
		if err = rows.Scan(&v.ID, &v.Name, &v.Revision, &v.Summary, &kinds, &price.ID, &price.PeriodKey, &price.Currency, &price.AmountMinor, &v.Published); err != nil {
			return nil, err
		}
		v.Products = strings.Split(kinds, ",")
		v.Prices = []Price{price}
		items = append(items, v)
	}
	return items, rows.Err()
}

type catalogWrite func(tx *sql.Tx, state string) (string, error)

// Changes to a product and its derived rows share a revision. A lost response
// can be replayed across replicas even after subsequent changes are committed.
func (s *Service) changeCatalog(ctx context.Context, actor, key, action, product string, revision uint64, input any, apply catalogWrite) (string, error) {
	if !validKey(key) || (product != "" && (!validID(product) || revision == 0)) {
		return "", ErrInvalid
	}
	body, err := json.Marshal([]any{product, revision, input})
	if err != nil {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(body)
	tx, err := s.catalogTx(ctx, actor, true)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var prior []byte
	var id string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=UNHEX(REPEAT('00',16)) AND action_key=? AND client_key=?`, actor, action, key).Scan(&prior, &id)
	if err == nil {
		if !bytes.Equal(prior, digest[:]) || !validID(id) {
			return "", ErrConflict
		}
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	var state string
	if product != "" {
		var current uint64
		err = tx.QueryRowContext(ctx, "SELECT state,catalog_revision FROM products WHERE id=UNHEX(?) FOR UPDATE", product).Scan(&state, &current)
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		if err != nil {
			return "", err
		}
		if current != revision {
			return "", ErrCatalogRevision
		}
		if state == "retired" {
			return "", ErrConflict
		}
	}
	id, err = apply(tx, state)
	if err != nil {
		return "", err
	}
	if product != "" {
		if _, err = tx.ExecContext(ctx, "UPDATE products SET catalog_revision=catalog_revision+1 WHERE id=UNHEX(?)", product); err != nil {
			return "", err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),UNHEX(REPEAT('00',16)),?,?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`, newID(), actor, action, key, digest[:], id)
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(REPEAT('00',16)),?,?,UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), actor, action, id, auditRequestID(ctx), digest[:])
	if err != nil {
		return "", err
	}
	return id, tx.Commit()
}

func validCatalogText(s string, limit int) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl) && utf8.RuneCountInString(s) <= limit
}

func (s *Service) CreateProduct(ctx context.Context, actor, key string, in ProductInput) (string, error) {
	if in.Name == "" || !validCatalogText(in.Name, 96) {
		return "", ErrInvalid
	}
	return s.changeCatalog(ctx, actor, key, "catalog.create", "", 0, in, func(tx *sql.Tx, _ string) (string, error) {
		if !lifecycle.Allowed("products", "", "draft") {
			return "", ErrConflict
		}
		id := newID()
		_, err := tx.ExecContext(ctx, `INSERT INTO products(id,name,state,sort_order,created_at)
 VALUES(UNHEX(?),?,'draft',?,UTC_TIMESTAMP(6))`, id, in.Name, in.SortOrder)
		return id, err
	})
}

func (s *Service) CreateVersion(ctx context.Context, actor, key, product string, revision uint64, in VersionInput) (string, error) {
	amount, err := strconv.ParseInt(in.AmountMinor, 10, 64)
	if !validID(product) || err != nil || amount <= 0 || strconv.FormatInt(amount, 10) != in.AmountMinor ||
		len(in.Products) < 1 || len(in.Products) > 3 || !validCatalogText(in.Summary, 512) {
		return "", ErrInvalid
	}
	seen := map[string]bool{}
	for _, kind := range in.Products {
		if seen[kind] || (kind != "subscription" && kind != "forward" && kind != "cdn") {
			return "", ErrInvalid
		}
		seen[kind] = true
	}
	return s.changeCatalog(ctx, actor, key, "catalog.version", product, revision, in, func(tx *sql.Tx, _ string) (string, error) {
		var number uint64
		err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(revision),0)+1 FROM plan_versions WHERE product_id=UNHEX(?)", product).Scan(&number)
		if err != nil {
			return "", err
		}
		id := newID()
		terms, err := json.Marshal(map[string]string{"summary": in.Summary})
		if err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO plan_versions(id,product_id,revision,terms)
 VALUES(UNHEX(?),UNHEX(?),?,?)`, id, product, number, terms); err != nil {
			return "", err
		}
		for i, kind := range in.Products {
			if _, err = tx.ExecContext(ctx, `INSERT INTO plan_items(plan_version,line_no,kind,policy)
 VALUES(UNHEX(?),?,?,'{}')`, id, i+1, kind); err != nil {
				return "", err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO prices(id,plan_version,period_key,currency,amount_minor,reset_rule)
 VALUES(UNHEX(?),UNHEX(?),'month','CNY',?,'monthly')`, newID(), id, amount)
		return id, err
	})
}

func (s *Service) PublishVersion(ctx context.Context, actor, key, product string, revision uint64, in PublicationInput) (string, error) {
	if !validID(product) || !validID(in.VersionID) || in.Action != "publish" && in.Action != "hide" {
		return "", ErrInvalid
	}
	return s.changeCatalog(ctx, actor, key, "catalog."+in.Action, product, revision, in, func(tx *sql.Tx, state string) (string, error) {
		var exists bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM plan_versions v
 JOIN prices pr ON pr.plan_version=v.id JOIN plan_items i ON i.plan_version=v.id
 WHERE v.product_id=UNHEX(?) AND v.id=UNHEX(?) AND `+monthlyPrice+")", product, in.VersionID).Scan(&exists)
		if err != nil {
			return "", err
		}
		if !exists {
			return "", ErrNotFound
		}
		// Only manage immediate global publications. A future or regional
		// window must never be silently truncated by a global replacement.
		var scoped, active bool
		err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(pub.region<>'global' OR pub.starts_at>=UTC_TIMESTAMP(6)),0),
 COALESCE(MAX(v.id=UNHEX(?)),0) FROM catalog_publications pub JOIN plan_versions v ON v.id=pub.plan_version
 WHERE v.product_id=UNHEX(?) AND (pub.ends_at IS NULL OR pub.ends_at>UTC_TIMESTAMP(6))`, in.VersionID, product).Scan(&scoped, &active)
		if err != nil {
			return "", err
		}
		if scoped {
			return "", ErrConflict
		}
		next := "published"
		if in.Action == "hide" {
			if !active {
				return "", ErrConflict
			}
			next = "hidden"
		} else if active && state == "published" {
			return "", ErrConflict
		}
		if state != next && !lifecycle.Allowed("products", state, next) {
			return "", ErrConflict
		}
		_, err = tx.ExecContext(ctx, `UPDATE catalog_publications pub JOIN plan_versions v ON v.id=pub.plan_version
 SET pub.ends_at=UTC_TIMESTAMP(6) WHERE v.product_id=UNHEX(?) AND pub.region='global'
 AND (pub.ends_at IS NULL OR pub.ends_at>UTC_TIMESTAMP(6))`, product)
		if err != nil {
			return "", err
		}
		if next == "published" {
			_, err = tx.ExecContext(ctx, `INSERT INTO catalog_publications(id,plan_version,region,starts_at)
 VALUES(UNHEX(?),UNHEX(?),'global',UTC_TIMESTAMP(6))`, newID(), in.VersionID)
			if err != nil {
				return "", err
			}
		}
		_, err = tx.ExecContext(ctx, "UPDATE products SET state=? WHERE id=UNHEX(?)", next, product)
		return in.VersionID, err
	})
}
