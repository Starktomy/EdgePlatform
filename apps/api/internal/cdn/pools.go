package cdn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const platformScopeID = "00000000000000000000000000000000"

func normalizePoolText(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > 96 || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
		return "", ErrInvalid
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", ErrInvalid
		}
	}
	return value, nil
}

func (s *Service) AdminPoolsPage(ctx context.Context, actor, after string, limit int) ([]Pool, error) {
	if !validID(actor) || limit < 1 || limit > 100 || after != "" && !validID(after) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),name,region FROM machine_pools
 WHERE JSON_CONTAINS(allowed_modules, '"cdn"')
 AND (?='' OR id>UNHEX(?)) ORDER BY id LIMIT ?`, after, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	pools := make([]Pool, 0, limit+1)
	for rows.Next() {
		var p Pool
		if err := rows.Scan(&p.ID, &p.Name, &p.Region); err != nil {
			return nil, err
		}
		pools = append(pools, p)
	}
	return pools, rows.Err()
}

func (s *Service) CreatePool(ctx context.Context, actor, key, nameInput, regionInput string) (Pool, error) {
	if !validID(actor) || !validKey(key) {
		return Pool{}, ErrInvalid
	}
	name, err := normalizePoolText(nameInput)
	if err != nil {
		return Pool{}, err
	}
	region, err := normalizePoolText(regionInput)
	if err != nil {
		return Pool{}, err
	}
	digest := sha256.Sum256([]byte("cdn.pool.create|" + name + "|" + region))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Pool{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return Pool{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return Pool{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, platformScopeID, "cdn.pool.create", key, digest, true); err != nil {
		return Pool{}, err
	} else if found {
		if len(result) != 16 {
			return Pool{}, ErrConflict
		}
		return loadPool(ctx, tx, hex.EncodeToString(result))
	}
	poolID, err := newID()
	if err != nil {
		return Pool{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO machine_pools(id,name,region,allowed_modules,constraints_json)
 VALUES(UNHEX(?),?,?,'["cdn"]','{}')`, poolID, name, region)
	if isDuplicate(err) {
		return Pool{}, ErrConflict
	}
	if err != nil {
		return Pool{}, err
	}
	raw, _ := hexBytes(poolID)
	if err := saveIdempotency(ctx, tx, actor, platformScopeID, "cdn.pool.create", key, digest, raw); err != nil {
		return Pool{}, err
	}
	if err := recordAudit(ctx, tx, platformScopeID, actor, "cdn.pool.create", poolID, digest[:]); err != nil {
		return Pool{}, err
	}
	if err := tx.Commit(); err != nil {
		return Pool{}, err
	}
	return Pool{ID: poolID, Name: name, Region: region}, nil
}

func loadPool(ctx context.Context, tx *sql.Tx, id string) (Pool, error) {
	var p Pool
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),name,region FROM machine_pools
 WHERE id=UNHEX(?) AND JSON_CONTAINS(allowed_modules, '"cdn"')`, id).Scan(&p.ID, &p.Name, &p.Region)
	if errors.Is(err, sql.ErrNoRows) {
		return Pool{}, ErrNotFound
	}
	return p, err
}
