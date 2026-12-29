package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strconv"
)

var ErrPolicyRevision = errors.New("routing approval policy has changed")

const approvalCategory = "routing.approval"

type ApprovalPolicy struct {
	Required           bool   `json:"required"`
	Revision           uint64 `json:"revision,string"`
	CanManage          bool   `json:"can_manage"`
	CanPublishDirectly bool   `json:"can_publish_directly"`
}

func policyDigest(revision uint64, required bool) [32]byte {
	return sha256.Sum256([]byte(approvalCategory + "\x00" + strconv.FormatUint(revision, 10) + "\x00" + strconv.FormatBool(required)))
}

// Revision one is the strict default, even on an existing installation with
// no settings yet. Once materialized it is a stable lock for all replicas.
// Writers lock it exclusively before appending. A direct release holds a
// shared lock until every member of a linked operation commits or rolls back.
func readPolicy(ctx context.Context, tx *sql.Tx, admin, publishing bool) (ApprovalPolicy, error) {
	p := ApprovalPolicy{Required: true, Revision: 1, CanManage: admin, CanPublishDirectly: admin}
	if publishing {
		var anchor []byte
		err := tx.QueryRowContext(ctx, `SELECT id FROM settings_versions
 WHERE category=? AND revision=1 LOCK IN SHARE MODE`, approvalCategory).Scan(&anchor)
		if errors.Is(err, sql.ErrNoRows) {
			return p, nil
		}
		if err != nil {
			return ApprovalPolicy{}, err
		}
	}
	var mode string
	var digest []byte
	err := tx.QueryRowContext(ctx, `SELECT revision,config_ref,digest FROM settings_versions
 WHERE category=? ORDER BY revision DESC LIMIT 1`, approvalCategory).Scan(&p.Revision, &mode, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return ApprovalPolicy{}, err
	}
	p.Required = mode == "true"
	expected := policyDigest(p.Revision, p.Required)
	if p.Revision == 0 || !p.Required && (p.Revision == 1 || mode != "false") || !bytes.Equal(digest, expected[:]) {
		return ApprovalPolicy{}, ErrConflict
	}
	p.CanPublishDirectly = admin || !p.Required
	return p, nil
}

func (s *Service) ApprovalPolicy(ctx context.Context, actor string) (ApprovalPolicy, error) {
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	defer tx.Rollback()
	admin, err := networkGrant(ctx, tx, actor, false)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	return readPolicy(ctx, tx, admin, false)
}

func (s *Service) SetApprovalPolicy(ctx context.Context, actor, key string, revision uint64, required bool) (ApprovalPolicy, error) {
	if !validKey(key) || revision == 0 || revision == ^uint64(0) {
		return ApprovalPolicy{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	defer tx.Rollback()
	admin, err := networkGrant(ctx, tx, actor, true)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	if !admin {
		return ApprovalPolicy{}, ErrDenied
	}
	initial := policyDigest(1, true)
	_, err = tx.ExecContext(ctx, `INSERT INTO settings_versions(id,category,revision,config_ref,digest)
 VALUES(?,?,1,'true',?) ON DUPLICATE KEY UPDATE id=id`, mustRandomID(), approvalCategory, initial[:])
	if err != nil {
		return ApprovalPolicy{}, err
	}
	p, err := readPolicy(ctx, tx, admin, false)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	request := policyDigest(revision, required)
	var stored []byte
	var result string
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys WHERE actor_id=UNHEX(?)
 AND scope_id=UNHEX(REPEAT('00',16)) AND action_key='routing.approval.set' AND client_key=?`, actor, key).Scan(&stored, &result)
	if err == nil {
		if !bytes.Equal(stored, request[:]) {
			return ApprovalPolicy{}, ErrConflict
		}
		if result != strconv.FormatUint(p.Revision, 10) {
			return ApprovalPolicy{}, ErrPolicyRevision
		}
		return p, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ApprovalPolicy{}, err
	}
	if p.Revision != revision {
		return ApprovalPolicy{}, ErrPolicyRevision
	}
	if required != p.Required {
		before := policyDigest(p.Revision, p.Required)
		p.Revision++
		p.Required = required
		after := policyDigest(p.Revision, p.Required)
		id := mustRandomID()
		_, err = tx.ExecContext(ctx, `INSERT INTO settings_versions(id,category,revision,config_ref,digest)
 VALUES(?,?,?,?,?)`, id, approvalCategory, p.Revision, strconv.FormatBool(required), after[:])
		if err != nil {
			return ApprovalPolicy{}, err
		}
		action := "routing.approval.disable"
		if required {
			action = "routing.approval.enable"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,before_digest,after_digest,recorded_at)
 VALUES(?,UNHEX(REPEAT('00',16)),?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
			mustRandomID(), actor, action, id, requestID(ctx), before[:], after[:])
		if err != nil {
			return ApprovalPolicy{}, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys
 (id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(?,UNHEX(?),UNHEX(REPEAT('00',16)),'routing.approval.set',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		mustRandomID(), actor, key, request[:], strconv.FormatUint(p.Revision, 10))
	if err != nil {
		return ApprovalPolicy{}, err
	}
	return p, tx.Commit()
}

func releasePolicy(ctx context.Context, tx *sql.Tx, actor string) (ApprovalPolicy, error) {
	admin, err := networkGrant(ctx, tx, actor, true)
	if err != nil {
		return ApprovalPolicy{}, err
	}
	return readPolicy(ctx, tx, admin, true)
}
