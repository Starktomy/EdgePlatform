package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

// A placement stores one certificate for all hosts. Keep a working multi-name
// certificate until the issuer can request the whole SAN set in one order.
func singleACMEHost(ctx context.Context, tx *sql.Tx, site string) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM domain_claims WHERE site_id=UNHEX(?) AND verified_at IS NOT NULL AND released_at IS NULL`, site).Scan(&count); err != nil {
		return err
	}
	if count != 1 {
		return ruleError("multiple_certificate_hosts", "多域名站点需要覆盖全部域名的证书", ErrConflict)
	}
	return nil
}

// Renew during the last third of validity, capped at thirty days. The unique
// claim slot serializes customer orders and all API replicas.
func (s *Service) scheduleRenewals(ctx context.Context, limit int) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var acquired sql.NullInt64
	if err = conn.QueryRowContext(ctx, `SELECT GET_LOCK(CONCAT('edge:cdn:renewal:',LEFT(SHA2(DATABASE(),256),48)),30)`).Scan(&acquired); err != nil {
		return err
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return ErrConflict
	}
	defer func() {
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(release, `SELECT RELEASE_LOCK(CONCAT('edge:cdn:renewal:',LEFT(SHA2(DATABASE(),256),48)))`)
	}()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO acme_orders(id,claim_id,account_ref,connection_id,challenge_type,request_key,state,retry_at)
 SELECT RANDOM_BYTES(16),b.claim_id,'p256-v1',o.connection_id,'dns-01',CONCAT('renew/',HEX(c.id)),'pending',UTC_TIMESTAMP(6)
 FROM certificate_bindings b JOIN certificates c ON c.id=b.certificate_id JOIN domain_claims d ON d.id=b.claim_id
 JOIN cdn_sites s ON s.id=d.site_id AND s.project_id=c.project_id
 JOIN acme_orders o ON o.certificate_id=c.id AND o.state='issued' AND o.claim_id=b.claim_id
 JOIN dns_connections n ON n.id=o.connection_id AND n.state='valid' AND n.project_id=s.project_id
 WHERE b.retired_at IS NULL AND d.verified_at IS NOT NULL AND d.released_at IS NULL
 AND TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(6),c.not_after)<=LEAST(2592000,TIMESTAMPDIFF(SECOND,c.not_before,c.not_after) DIV 3)
 AND NOT EXISTS(SELECT 1 FROM acme_orders x WHERE x.claim_id=b.claim_id AND (x.live_slot=1 OR x.request_key=CONCAT('renew/',HEX(c.id))))
 AND NOT EXISTS(SELECT 1 FROM domain_claims other WHERE other.site_id=d.site_id AND other.id<>d.id AND other.verified_at IS NOT NULL AND other.released_at IS NULL)
 ORDER BY c.not_after LIMIT ? ON DUPLICATE KEY UPDATE id=acme_orders.id`, limit)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// Publishing is retried separately from issuance. A missing machine key
// must not consume another order at the CA.
func (s *Service) publishIssuedCertificates(ctx context.Context, limit int) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id,delivery_pending,challenge_value IS NOT NULL FROM acme_orders
 WHERE ((state='issued' AND delivery_pending=TRUE) OR (state IN ('issued','failed','expired') AND challenge_value IS NOT NULL))
 AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6)) ORDER BY retry_at,id LIMIT ?`, limit)
	if err != nil {
		return err
	}
	type work struct {
		id               []byte
		publish, cleanup bool
	}
	var queue []work
	for rows.Next() {
		var item work
		if err = rows.Scan(&item.id, &item.publish, &item.cleanup); err != nil {
			rows.Close()
			return err
		}
		queue = append(queue, item)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	var failures error
	for _, item := range queue {
		var workErr error
		if item.publish {
			workErr = s.publishIssuedCertificate(ctx, item.id)
		}
		// Failed certificate delivery must not prevent challenge cleanup.
		// Likewise, a lingering TXT should never trigger a second issuance.
		if item.cleanup {
			workErr = errors.Join(workErr, s.clearChallenge(ctx, item.id, nil))
		}
		if workErr != nil {
			_, retryErr := s.db.ExecContext(ctx, `UPDATE acme_orders SET retry_at=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE
 WHERE id=? AND state IN ('issued','failed','expired') AND (delivery_pending=TRUE OR challenge_value IS NOT NULL)
 AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6))`, item.id)
			failures = errors.Join(failures, workErr, retryErr)
		}
	}
	return failures
}

func (s *Service) publishIssuedCertificate(ctx context.Context, id []byte) error {
	tx, err := s.begin(ctx, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var site, fingerprint []byte
	err = tx.QueryRowContext(ctx, `SELECT d.site_id,c.fingerprint FROM acme_orders o
 JOIN domain_claims d ON d.id=o.claim_id JOIN certificates c ON c.id=o.certificate_id
 JOIN certificate_materials m ON m.certificate_id=c.id WHERE o.id=? AND o.state='issued' AND o.delivery_pending=TRUE
 AND (o.retry_at IS NULL OR o.retry_at<=UTC_TIMESTAMP(6))`, id).
		Scan(&site, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.machine_id FROM cdn_placements p JOIN assignments a ON a.machine_id=p.machine_id
 JOIN cdn_releases r ON r.assignment_id=a.id AND r.revision=a.desired_rev
 JOIN cdn_release_sites rs ON rs.operation_id=r.operation_id AND rs.site_id=p.site_id
 WHERE p.site_id=? AND p.certificate_sha256=? AND a.module=3 AND a.retired_at IS NULL AND r.cdn_manifest IS NOT NULL
 AND r.expires_at>UTC_TIMESTAMP(6) AND (r.verified IS NULL OR r.verified=1) ORDER BY p.machine_id`, site, fingerprint)
	if err != nil {
		return err
	}
	var machines [][]byte
	for rows.Next() {
		var machine []byte
		if err = rows.Scan(&machine); err != nil {
			rows.Close()
			return err
		}
		machines = append(machines, machine)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, machine := range machines {
		var ok int
		if err = tx.QueryRowContext(ctx, `SELECT 1 FROM machines WHERE id=? FOR UPDATE`, machine).Scan(&ok); err != nil {
			return err
		}
	}
	err = tx.QueryRowContext(ctx, `SELECT d.site_id,c.fingerprint FROM acme_orders o
 JOIN domain_claims d ON d.id=o.claim_id JOIN certificates c ON c.id=o.certificate_id
 JOIN certificate_materials m ON m.certificate_id=c.id WHERE o.id=? AND o.state='issued' AND o.delivery_pending=TRUE
 AND (o.retry_at IS NULL OR o.retry_at<=UTC_TIMESTAMP(6)) FOR UPDATE`, id).
		Scan(&site, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	siteID := hex.EncodeToString(site)
	alreadyDelivered := errors.New("certificate already in published snapshot")
	var pending error
	for _, machine := range machines {
		_, err = s.amendPublishedSiteTx(ctx, tx, machine, siteID, func(target *artifact.Site) error {
			if len(target.SealedCertificateRef) > 0 && bytesEqual(target.CertificateSha256, fingerprint) {
				return alreadyDelivered
			}
			sealed, err := s.sealedCertificateForMachineTx(ctx, tx, hex.EncodeToString(machine), siteID, hex.EncodeToString(fingerprint), target.VerifiedHosts)
			if err != nil {
				return err
			}
			if len(sealed) == 0 {
				return ErrInvalid
			}
			target.CertificateSha256 = fingerprint
			target.SealedCertificateRef = sealed
			return nil
		})
		var unavailable *RuleError
		if errors.As(err, &unavailable) && unavailable.Code == "machine_key_unavailable" {
			// Sealing fails before this replica writes anything. Commit online
			// replicas now and let the next pass skip their new snapshots.
			pending = err
			continue
		}
		if err != nil && !errors.Is(err, alreadyDelivered) {
			return err
		}
	}
	if pending != nil {
		return errors.Join(pending, tx.Commit())
	}
	if _, err = tx.ExecContext(ctx, `UPDATE acme_orders SET delivery_pending=FALSE,retry_at=NULL WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// clearChallenge serializes an exact TXT deletion with lease takeovers.
// The durable marker survives a crash on either side of the DNS operation.
// A nil lease is only valid for finished orders.
func (s *Service) clearChallenge(ctx context.Context, id, lease []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.begin(ctx, false)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var value string
	err = tx.QueryRowContext(ctx, `SELECT challenge_value FROM acme_orders WHERE id=? AND challenge_value IS NOT NULL
 AND ((state='validating' AND lease_id=? AND retry_at>UTC_TIMESTAMP(6))
 OR (? IS NULL AND state IN ('issued','failed','expired') AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6))))`,
		id, lease, lease).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		if lease == nil {
			return nil
		}
		return ErrConflict
	}
	if err != nil {
		return err
	}
	var domain, zone, kind string
	var connection, sealed []byte
	err = tx.QueryRowContext(ctx, `SELECT d.canonical_name,c.zone,c.provider,c.id,c.credential_ref FROM acme_orders o
 JOIN domain_claims d ON d.id=o.claim_id JOIN cdn_sites s ON s.id=d.site_id
 JOIN dns_connections c ON c.id=o.connection_id AND c.project_id=s.project_id
 WHERE o.id=? AND c.state='valid' AND d.verified_at IS NOT NULL AND d.released_at IS NULL`, id).Scan(&domain, &zone, &kind, &connection, &sealed)
	if err != nil {
		return err
	}
	if !withinDNSZone(domain, zone) || value == "" {
		return ErrInvalid
	}
	if err = tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return err
	}
	creds, err := s.openDNS(connection, sealed)
	if err != nil {
		return err
	}
	provider, err := s.providers(kind, zone, creds)
	if err != nil {
		return err
	}
	if err = provider.ChallengeTXT(ctx, "_acme-challenge."+domain, value, 0, false); err != nil {
		return err
	}
	tx, err = s.begin(ctx, true)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE acme_orders SET challenge_value=NULL,retry_at=IF(state='validating' OR delivery_pending=TRUE,retry_at,NULL)
 WHERE id=? AND challenge_value=? AND ((state='validating' AND lease_id=?) OR (? IS NULL AND state IN ('issued','failed','expired')))`,
		id, value, lease, lease); err != nil {
		return err
	}
	return tx.Commit()
}
