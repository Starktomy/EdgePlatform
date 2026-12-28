package cdn

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"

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
	_, err := s.db.ExecContext(ctx, `INSERT INTO acme_orders(id,claim_id,account_ref,connection_id,challenge_type,request_key,state,retry_at)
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
	return err
}

// Publishing is retried separately from issuance. A missing machine key
// must not consume another order at the CA.
func (s *Service) publishIssuedCertificates(ctx context.Context, limit int) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM acme_orders WHERE state='issued' AND delivery_pending=TRUE
 AND (retry_at IS NULL OR retry_at<=UTC_TIMESTAMP(6)) ORDER BY retry_at,id LIMIT ?`, limit)
	if err != nil {
		return err
	}
	var ids [][]byte
	for rows.Next() {
		var id []byte
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	var failures error
	for _, id := range ids {
		if err = s.publishIssuedCertificate(ctx, id); err != nil {
			_, updateErr := s.db.ExecContext(ctx, `UPDATE acme_orders SET retry_at=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE WHERE id=? AND delivery_pending=TRUE`, id)
			failures = errors.Join(failures, err, updateErr)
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
 JOIN certificate_materials m ON m.certificate_id=c.id WHERE o.id=? AND o.state='issued' AND o.delivery_pending=TRUE FOR UPDATE`, id).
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
 AND r.expires_at>UTC_TIMESTAMP(6) AND (r.verified IS NULL OR r.verified=1) ORDER BY p.machine_id FOR UPDATE`, site, fingerprint)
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
	siteID := hex.EncodeToString(site)
	for _, machine := range machines {
		_, err = s.amendPublishedSiteTx(ctx, tx, machine, siteID, func(target *artifact.Site) error {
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
		if err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE acme_orders SET delivery_pending=FALSE,retry_at=NULL WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}
