package metering

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

const (
	defaultProxyQuotaBytes = uint64(100 << 30)
	defaultCDNQuota        = uint64(1 << 40)
)

type quotaPeriod struct {
	key         string
	projectID   string
	poolID      []byte
	periodID    []byte
	ratioNum    uint64
	ratioDen    uint64
	ceiling     uint64
	consumed    uint64
	outstanding uint64
	endAt       time.Time
	billed      uint64
	grant       []byte
}

func (p *quotaPeriod) rate(quantity uint64) uint64 {
	if p.ratioNum == 0 {
		return quantity
	}
	billed, err := scaledUnits(quantity, p.ratioNum, p.ratioDen)
	if err != nil {
		return quantity
	}
	return billed
}

func ensureQuota(ctx context.Context, tx *sql.Tx, project, entitlement []byte, metric string, at time.Time) (*quotaPeriod, error) {
	var policyRaw string
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(CAST(pi.policy AS CHAR),'{}')
 FROM entitlements e JOIN plan_items pi ON pi.plan_version=e.plan_version AND pi.line_no=e.line_no
 WHERE e.id=? AND e.project_id=? FOR UPDATE`, entitlement, project).Scan(&policyRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	policyDigest := sha256.Sum256([]byte(policyRaw))
	projectHex := strings.ToLower(hex.EncodeToString(project))
	poolID := stableID("quota/pool", projectHex, metric)
	start := time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	periodID := stablePeriodID(poolID, start)
	ceiling := quotaBytes(policyRaw, metric)

	if _, err = tx.ExecContext(ctx, `INSERT INTO quota_pools(id,project_id,metric,unit_key,policy_digest)
 VALUES(?,?,?,'bytes',?) ON DUPLICATE KEY UPDATE policy_digest=VALUES(policy_digest)`,
		poolID, project, metric, policyDigest[:]); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO quota_periods
 (id,pool_id,project_id,metric,start_at,end_at,ceiling,outstanding,consumed)
 VALUES(?,?,?,?,?,?,?,0,0)
 ON DUPLICATE KEY UPDATE ceiling=GREATEST(ceiling,VALUES(ceiling))`,
		periodID, poolID, project, metric, start, end, ceiling); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT IGNORE INTO quota_members(project_id,entitlement_id,period_id)
 VALUES(?,?,?)`, project, entitlement, periodID); err != nil {
		return nil, err
	}
	period := &quotaPeriod{
		key: projectHex + "\x00" + metric, projectID: projectHex,
		poolID: poolID, periodID: periodID, endAt: end,
	}
	if err = tx.QueryRowContext(ctx, `SELECT ceiling,consumed,outstanding
 FROM quota_periods WHERE id=? FOR UPDATE`, periodID).Scan(&period.ceiling, &period.consumed, &period.outstanding); err != nil {
		return nil, err
	}
	ratioNum, ratioDen := uint64(1), uint64(1)
	err = tx.QueryRowContext(ctx, `SELECT numerator,denominator FROM rate_windows
 WHERE pool_id=? AND starts_at<=? AND ends_at>? ORDER BY revision DESC LIMIT 1`, poolID, at, at).Scan(&ratioNum, &ratioDen)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	period.ratioNum, period.ratioDen = ratioNum, ratioDen
	return period, nil
}

func quotaPeriodID(project, metric string, at time.Time) ([]byte, error) {
	raw, err := hex.DecodeString(project)
	if err != nil || len(raw) != 16 {
		return nil, ErrInvalid
	}
	poolID := stableID("quota/pool", strings.ToLower(project), metric)
	start := time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
	return stablePeriodID(poolID, start), nil
}

func stableID(parts ...string) []byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	return append([]byte(nil), hash.Sum(nil)[:16]...)
}

func stablePeriodID(poolID []byte, start time.Time) []byte {
	hash := sha256.New()
	hash.Write(poolID)
	hash.Write([]byte(start.UTC().Format("2006-01-02T15:04:05Z")))
	return append([]byte(nil), hash.Sum(nil)[:16]...)
}

func quotaBytes(policy, metric string) uint64 {
	var values map[string]json.RawMessage
	if json.Unmarshal([]byte(policy), &values) != nil {
		return defaultQuota(metric)
	}
	for _, key := range []string{"quota_bytes", "quota"} {
		raw := values[key]
		if len(raw) == 0 {
			continue
		}
		var number uint64
		if json.Unmarshal(raw, &number) == nil && number > 0 {
			return number
		}
		var text string
		if json.Unmarshal(raw, &text) == nil {
			number, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
			if err == nil && number > 0 {
				return number
			}
		}
	}
	return defaultQuota(metric)
}

func defaultQuota(metric string) uint64 {
	if strings.HasPrefix(metric, "cdn_") {
		return defaultCDNQuota
	}
	return defaultProxyQuotaBytes
}

func mustHex(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}
