package commerce

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"sort"
	"strings"

	"edge.local/platform/apps/api/internal/lifecycle"
)

type PaymentChannel struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	AccountKey string `json:"account_key"`
	State      string `json:"state"`
}

func (s *Service) CreatePaymentChannel(ctx context.Context, actor, key, method, accountKey, signingRef string) (PaymentChannel, error) {
	if !validID(actor) || !validKey(key) || method != "stripe" || accountKey == "" || len(accountKey) > 96 ||
		strings.TrimSpace(accountKey) != accountKey || !strings.HasPrefix(signingRef, "file:/") {
		return PaymentChannel{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return PaymentChannel{}, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor, true); err != nil {
		return PaymentChannel{}, err
	}
	provider, err := loadStripeProvider(signingRef)
	if err != nil {
		return PaymentChannel{}, err
	}
	clear(provider.secretKey)
	clear(provider.webhookSecret)
	zeroScope := make([]byte, 16)
	digest := sha256.Sum256([]byte("payment.channel.create\x00" + method + "\x00" + accountKey + "\x00" + signingRef))
	var storedDigest, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='payment.channel.create' AND client_key=? FOR UPDATE`,
		actor, zeroScope, []byte(key)).Scan(&storedDigest, &resultRef)
	if err == nil {
		if !bytes.Equal(storedDigest, digest[:]) || len(resultRef) != 16 {
			return PaymentChannel{}, ErrConflict
		}
		return loadPaymentChannelAdminTx(ctx, tx, resultRef)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PaymentChannel{}, err
	}
	if !lifecycle.Allowed("payment_channels", "", "disabled") || !lifecycle.Allowed("payment_channels", "disabled", "enabled") {
		return PaymentChannel{}, ErrConflict
	}
	id := newID()
	if _, err = tx.ExecContext(ctx, `INSERT INTO payment_channels(id,method,account_key,signing_ref,state)
 VALUES(UNHEX(?),?,?,?,'disabled')`, id, method, accountKey, []byte(signingRef)); err != nil {
		return PaymentChannel{}, ErrConflict
	}
	if _, err = tx.ExecContext(ctx, "UPDATE payment_channels SET state='enabled' WHERE id=UNHEX(?) AND state='disabled'", id); err != nil {
		return PaymentChannel{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,'payment.channel.create',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 30 DAY)`,
		newID(), actor, zeroScope, []byte(key), digest[:], mustHexStrict(id)); err != nil {
		return PaymentChannel{}, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(UNHEX(?),UNHEX(REPEAT('00',16)),?,'payment.channel.create',UNHEX(?),UNHEX(?),?,UTC_TIMESTAMP(6))`,
		newID(), actor, id, auditRequestID(ctx), digest[:]); err != nil {
		return PaymentChannel{}, err
	}
	channel, err := loadPaymentChannelAdminTx(ctx, tx, mustHexStrict(id))
	if err != nil {
		return PaymentChannel{}, err
	}
	if err = tx.Commit(); err != nil {
		return PaymentChannel{}, err
	}
	return channel, nil
}

func loadPaymentChannelAdminTx(ctx context.Context, tx *sql.Tx, rawID []byte) (PaymentChannel, error) {
	var channel PaymentChannel
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),method,account_key,state FROM payment_channels
 WHERE id=?`, rawID).Scan(&channel.ID, &channel.Method, &channel.AccountKey, &channel.State)
	if errors.Is(err, sql.ErrNoRows) {
		return PaymentChannel{}, ErrNotFound
	}
	return channel, err
}

func (s *Service) PaymentChannels(ctx context.Context, actor string) ([]PaymentChannel, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeFinanceStaff(ctx, tx, actor, false); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),method,account_key,state
 FROM payment_channels ORDER BY method,account_key,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := make([]PaymentChannel, 0)
	for rows.Next() {
		var channel PaymentChannel
		if err = rows.Scan(&channel.ID, &channel.Method, &channel.AccountKey, &channel.State); err != nil {
			return nil, err
		}
		channels = append(channels, channel)
	}
	sort.Slice(channels, func(i, j int) bool { return channels[i].ID < channels[j].ID })
	return channels, rows.Err()
}
