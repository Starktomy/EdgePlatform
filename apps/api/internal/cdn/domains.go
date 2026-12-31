package cdn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

const challengeTTL = "15 MINUTE"

func newChallengeValue() (string, [32]byte, error) {
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", [32]byte{}, err
	}
	value := "edge-verify=" + base64.RawURLEncoding.EncodeToString(token[:])
	return value, sha256.Sum256([]byte(value)), nil
}

func recordName(domain string) string {
	return "_edge-challenge." + domain
}

func insertClaim(ctx context.Context, tx *sql.Tx, siteID, domain string) (DomainChallenge, error) {
	claimID, err := newID()
	if err != nil {
		return DomainChallenge{}, err
	}
	value, digest, err := newChallengeValue()
	if err != nil {
		return DomainChallenge{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO domain_claims
 (id,site_id,canonical_name,challenge_digest,expires_at)
 VALUES(UNHEX(?),UNHEX(?),?,?,UTC_TIMESTAMP(6)+INTERVAL `+challengeTTL+`)`, claimID, siteID, []byte(domain), digest[:])
	if isDuplicate(err) {
		return DomainChallenge{}, ErrConflict
	}
	if err != nil {
		return DomainChallenge{}, err
	}
	expires, err := claimExpiry(ctx, tx, claimID)
	if err != nil {
		return DomainChallenge{}, err
	}
	return DomainChallenge{ClaimID: claimID, Domain: domain, RecordName: recordName(domain),
		RecordType: "TXT", Value: value, ExpiresAt: expires}, nil
}

func claimExpiry(ctx context.Context, tx *sql.Tx, claimID string) (string, error) {
	var expires string
	err := tx.QueryRowContext(ctx, `SELECT DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ')
 FROM domain_claims WHERE id=UNHEX(?)`, claimID).Scan(&expires)
	return expires, err
}

func (s *Service) AddDomain(ctx context.Context, actor, project, siteID, key, domainInput string) (DomainChallenge, error) {
	return s.ProjectSites(actor, project).AddDomain(ctx, siteID, key, domainInput)
}

func (op SiteOperations) AddDomain(ctx context.Context, siteID, key, domainInput string) (DomainChallenge, error) {
	s, actor := op.service, op.actor
	if !validKey(key) || !validID(siteID) {
		return DomainChallenge{}, ErrInvalid
	}
	domain, err := normalizeDomain(domainInput)
	if err != nil {
		return DomainChallenge{}, err
	}
	digest := sha256.Sum256([]byte("cdn.domain.add|" + siteID + "|" + domain))
	tx, err := s.begin(ctx, true)
	if err != nil {
		return DomainChallenge{}, err
	}
	defer tx.Rollback()
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
	if err != nil {
		return DomainChallenge{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, project, "cdn.domain.add", key, digest, true); err != nil {
		return DomainChallenge{}, err
	} else if found {
		if len(result) != 16 {
			return DomainChallenge{}, ErrConflict
		}
		claimID := hex.EncodeToString(result)
		var site string
		var released bool
		err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(site_id)),released_at IS NOT NULL
 FROM domain_claims WHERE id=UNHEX(?)`, claimID).Scan(&site, &released)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (site != siteID || released) {
			return DomainChallenge{}, ErrConflict
		}
		if err != nil {
			return DomainChallenge{}, err
		}
		expires, err := claimExpiry(ctx, tx, claimID)
		if err != nil {
			return DomainChallenge{}, err
		}
		return DomainChallenge{ClaimID: claimID, Domain: domain, RecordName: recordName(domain),
			RecordType: "TXT", ExpiresAt: expires, Replayed: true}, nil
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`,
		siteID, project).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainChallenge{}, ErrNotFound
	}
	if err != nil {
		return DomainChallenge{}, err
	}

	var claimID, claimSite string
	var verified, expired bool
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(site_id)),
 verified_at IS NOT NULL, expires_at<=UTC_TIMESTAMP(6)
 FROM domain_claims WHERE canonical_name=? AND live_slot=1 FOR UPDATE`, []byte(domain)).
		Scan(&claimID, &claimSite, &verified, &expired)
	var challenge DomainChallenge
	switch {
	case errors.Is(err, sql.ErrNoRows):
		challenge, err = insertClaim(ctx, tx, siteID, domain)
		if err != nil {
			return DomainChallenge{}, err
		}
	case err != nil:
		return DomainChallenge{}, err
	case claimSite != siteID:
		if verified || !expired {
			return DomainChallenge{}, ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE domain_claims SET released_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)`, claimID); err != nil {
			return DomainChallenge{}, err
		}
		challenge, err = insertClaim(ctx, tx, siteID, domain)
		if err != nil {
			return DomainChallenge{}, err
		}
	case verified:
		return DomainChallenge{}, ErrConflict
	default:
		value, digest, err := newChallengeValue()
		if err != nil {
			return DomainChallenge{}, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE domain_claims SET challenge_digest=?, expires_at=UTC_TIMESTAMP(6)+INTERVAL `+challengeTTL+`
 WHERE id=UNHEX(?)`, digest[:], claimID)
		if err != nil {
			return DomainChallenge{}, err
		}
		expires, err := claimExpiry(ctx, tx, claimID)
		if err != nil {
			return DomainChallenge{}, err
		}
		challenge = DomainChallenge{ClaimID: claimID, Domain: domain, RecordName: recordName(domain),
			RecordType: "TXT", Value: value, ExpiresAt: expires}
	}
	rawClaim, _ := hexBytes(challenge.ClaimID)
	if err := saveIdempotency(ctx, tx, actor, project, "cdn.domain.add", key, digest, rawClaim); err != nil {
		return DomainChallenge{}, err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.domain.add", siteID, digest[:]); err != nil {
		return DomainChallenge{}, err
	}
	if err := tx.Commit(); err != nil {
		return DomainChallenge{}, err
	}
	return challenge, nil
}

func normalizeTXT(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	return value
}

func (s *Service) VerifyDomain(ctx context.Context, actor, project, siteID, claimID string) (DomainVerification, error) {
	return s.ProjectSites(actor, project).VerifyDomain(ctx, siteID, claimID)
}

func (op SiteOperations) VerifyDomain(ctx context.Context, siteID, claimID string) (DomainVerification, error) {
	s, actor := op.service, op.actor
	if !validID(siteID) || !validID(claimID) {
		return DomainVerification{}, ErrInvalid
	}

	// Finish the first transaction before performing DNS I/O. Never hold a
	// database row lock across a client-controlled lookup.
	tx, err := s.begin(ctx, true)
	if err != nil {
		return DomainVerification{}, err
	}
	project, projectAccess, err := op.authorize(ctx, tx, siteID, true)
	if err != nil {
		tx.Rollback()
		return DomainVerification{}, err
	}
	var domain string
	var digest []byte
	var verified, released, expired bool
	err = tx.QueryRowContext(ctx, `SELECT CONVERT(c.canonical_name USING utf8mb4),c.challenge_digest,
 c.verified_at IS NOT NULL,c.released_at IS NOT NULL,c.expires_at<=UTC_TIMESTAMP(6)
 FROM domain_claims c JOIN cdn_sites s ON s.id=c.site_id
 WHERE c.id=UNHEX(?) AND c.site_id=UNHEX(?) AND s.project_id=UNHEX(?) FOR UPDATE`, claimID, siteID, project).
		Scan(&domain, &digest, &verified, &released, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		tx.Rollback()
		return DomainVerification{}, ErrNotFound
	}
	if err != nil {
		tx.Rollback()
		return DomainVerification{}, err
	}
	if released {
		tx.Rollback()
		return DomainVerification{}, ErrConflict
	}
	if verified {
		if err := tx.Commit(); err != nil {
			return DomainVerification{}, err
		}
		return DomainVerification{ClaimID: claimID, Domain: domain, Verified: true, State: "verified", CheckedAt: checkedAt()}, nil
	}
	if expired {
		// Releasing an expired, unverified reservation makes the name
		// available again. It never changes an active site snapshot.
		if _, err := tx.ExecContext(ctx, `UPDATE domain_claims SET released_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)`, claimID); err != nil {
			tx.Rollback()
			return DomainVerification{}, err
		}
		if err := tx.Commit(); err != nil {
			return DomainVerification{}, err
		}
		return DomainVerification{ClaimID: claimID, Domain: domain, Verified: false, State: "expired", CheckedAt: checkedAt()}, nil
	}
	if err := tx.Commit(); err != nil {
		return DomainVerification{}, err
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	records, lookupErr := s.resolver.LookupTXT(lookupCtx, recordName(domain))
	cancel()
	if lookupErr != nil && ctx.Err() != nil {
		return DomainVerification{}, ctx.Err()
	}
	matched := false
	if lookupErr == nil {
		for _, record := range records {
			value := normalizeTXT(record)
			h := sha256.Sum256([]byte(value))
			if subtle.ConstantTimeCompare(h[:], digest) == 1 {
				matched = true
				break
			}
		}
	}
	if !matched {
		return DomainVerification{ClaimID: claimID, Domain: domain, Verified: false, State: "pending", CheckedAt: checkedAt()}, nil
	}

	tx, err = s.begin(ctx, true)
	if err != nil {
		return DomainVerification{}, err
	}
	defer tx.Rollback()
	project, projectAccess, err = op.authorize(ctx, tx, siteID, true)
	if err != nil {
		return DomainVerification{}, err
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM cdn_sites WHERE id=UNHEX(?) AND project_id=UNHEX(?) FOR UPDATE`, siteID, project).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainVerification{}, ErrNotFound
	}
	if err != nil {
		return DomainVerification{}, err
	}
	var currentDigest []byte
	var currentVerified, currentReleased, currentExpired bool
	err = tx.QueryRowContext(ctx, `SELECT challenge_digest,verified_at IS NOT NULL,released_at IS NOT NULL,expires_at<=UTC_TIMESTAMP(6)
 FROM domain_claims WHERE id=UNHEX(?) AND site_id=UNHEX(?) FOR UPDATE`, claimID, siteID).
		Scan(&currentDigest, &currentVerified, &currentReleased, &currentExpired)
	if errors.Is(err, sql.ErrNoRows) {
		return DomainVerification{}, ErrNotFound
	}
	if err != nil {
		return DomainVerification{}, err
	}
	if currentReleased {
		return DomainVerification{}, ErrConflict
	}
	if currentVerified {
		if err := tx.Commit(); err != nil {
			return DomainVerification{}, err
		}
		return DomainVerification{ClaimID: claimID, Domain: domain, Verified: true, State: "verified", CheckedAt: checkedAt()}, nil
	}
	if currentExpired || subtle.ConstantTimeCompare(currentDigest, digest) != 1 {
		if err := tx.Commit(); err != nil {
			return DomainVerification{}, err
		}
		state := "pending"
		if currentExpired {
			state = "expired"
		}
		return DomainVerification{ClaimID: claimID, Domain: domain, Verified: false, State: state, CheckedAt: checkedAt()}, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE domain_claims SET verified_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)`, claimID); err != nil {
		return DomainVerification{}, err
	}
	site, err := loadSiteTx(ctx, tx, siteID)
	if err != nil {
		return DomainVerification{}, err
	}
	actionDigest := sha256.Sum256([]byte("cdn.domain.verify|" + siteID + "|" + domain))
	if _, err := advanceSite(ctx, tx, siteID, site, site.Label, site.Enabled, site.Origins, nil); err != nil {
		return DomainVerification{}, err
	}
	if err := recordAudit(ctx, tx, projectAccess.orgID, actor, "cdn.domain.verify", siteID, actionDigest[:]); err != nil {
		return DomainVerification{}, err
	}
	if err := tx.Commit(); err != nil {
		return DomainVerification{}, err
	}
	return DomainVerification{ClaimID: claimID, Domain: domain, Verified: true, State: "verified", CheckedAt: checkedAt()}, nil
}
