package provision

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/machineresources"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"google.golang.org/protobuf/proto"
)

const (
	defaultReleaseTTL = 300
	minReleaseTTL     = 15
	maxReleaseTTL     = 86400
)

var wires = proto.MarshalOptions{Deterministic: true}

type ReleaseInput struct {
	ExpiresInSeconds uint32
}

type ReleaseStatus struct {
	Revision   string `json:"revision"`
	State      string `json:"state"`
	Verified   bool   `json:"verified"`
	Pending    bool   `json:"pending"`
	Expired    bool   `json:"expired"`
	ExpiresAt  string `json:"expires_at"`
	ReceivedAt string `json:"received_at,omitempty"`
	ErrorCode  string `json:"error_code,omitempty"`
}

type StageInput struct {
	Machine    []byte
	Revision   uint64
	Now        time.Time
	Expires    time.Time
	Secret     []byte
	CertDigest []byte
	Epoch      uint64
}

type StagedRelease struct {
	OperationID   []byte
	ArtifactID    []byte
	CertDigest    []byte
	ContentDigest []byte
	Instruction   []byte
	ExpiresAt     time.Time
}

func newRandom16() ([]byte, error) {
	out := make([]byte, 16)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return out, nil
}

func maxUint64() uint64 { return ^uint64(0) }

// PrepareAssignmentTx creates or advances the single PROXY assignment owned by
// a machine and synchronizes its endpoint targets with current placements.
// Callers must already hold the machine row lock.
func PrepareAssignmentTx(ctx context.Context, tx *sql.Tx, machine, org []byte, revision uint64) error {
	if len(machine) != 16 || len(org) != 16 || revision == 0 {
		return ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,resource_id,active_rev,state
 FROM assignments WHERE machine_id=? AND module=4 AND retired_at IS NULL ORDER BY id FOR UPDATE`, machine)
	if err != nil {
		return err
	}
	type assignmentRow struct {
		id, resource []byte
		activeRev    uint64
		state        string
	}
	var assignments []assignmentRow
	for rows.Next() {
		var item assignmentRow
		if err := rows.Scan(&item.id, &item.resource, &item.activeRev, &item.state); err != nil {
			rows.Close()
			return err
		}
		assignments = append(assignments, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(assignments) > 1 {
		return ruleError("assignment_conflict", "节点存在多个订阅代理部署", ErrConflict)
	}
	if len(assignments) == 0 {
		_, err = tx.ExecContext(ctx, `INSERT INTO assignments
 (id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(?,?,?,4,?,?,0,'preparing')`, machine, org, machine, machine, revision)
		if isDuplicate(err) {
			return ruleError("assignment_conflict", "节点代理部署标识已被占用", ErrConflict)
		}
		if err != nil {
			return err
		}
	} else {
		item := assignments[0]
		if !bytes.Equal(item.id, machine) || !bytes.Equal(item.resource, machine) {
			return ruleError("assignment_conflict", "节点已有其他代理部署", ErrConflict)
		}
		nextState := item.state
		if item.activeRev == 0 || item.state == "failed" {
			nextState = "preparing"
		}
		_, err = tx.ExecContext(ctx, `UPDATE assignments SET desired_rev=?,state=? WHERE id=? AND machine_id=?`,
			revision, nextState, machine, machine)
		if err != nil {
			return err
		}
	}

	placementRows, err := tx.QueryContext(ctx, `SELECT endpoint_id,weight FROM proxy_endpoint_placements
 WHERE machine_id=? AND enabled=TRUE ORDER BY endpoint_id FOR UPDATE`, machine)
	if err != nil {
		return err
	}
	type placement struct {
		endpoint []byte
		weight   uint32
	}
	var placements []placement
	for placementRows.Next() {
		var item placement
		if err := placementRows.Scan(&item.endpoint, &item.weight); err != nil {
			placementRows.Close()
			return err
		}
		placements = append(placements, item)
	}
	if err := placementRows.Close(); err != nil {
		return err
	}
	if err := placementRows.Err(); err != nil {
		return err
	}
	if len(placements) == 0 {
		return ruleError("no_placements", "节点没有启用的代理入口", ErrConflict)
	}
	for _, item := range placements {
		_, err = tx.ExecContext(ctx, `INSERT INTO proxy_endpoint_targets(endpoint_id,assignment_id,weight,ready_until)
 VALUES(?,?,?,NULL)
 ON DUPLICATE KEY UPDATE weight=VALUES(weight)`, item.endpoint, machine, item.weight)
		if err != nil {
			return err
		}
	}
	placeholders := make([]string, len(placements))
	args := make([]any, 0, len(placements)+1)
	args = append(args, machine)
	for i, item := range placements {
		placeholders[i] = "?"
		args = append(args, item.endpoint)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM proxy_endpoint_targets
 WHERE assignment_id=? AND endpoint_id NOT IN (`+strings.Join(placeholders, ",")+`)`, args...)
	return err
}

func loadStageCredentialTx(ctx context.Context, tx *sql.Tx, machine, cert []byte, now time.Time) ([]byte, []byte, error) {
	var digest, leaf []byte
	var err error
	if len(cert) == 0 {
		err = tx.QueryRowContext(ctx, `SELECT k.cert_digest,k.leaf_der
 FROM machine_credentials k JOIN machines m ON m.id=k.machine_id AND m.auth_epoch=k.auth_epoch
 WHERE k.machine_id=? AND k.revoked_at IS NULL AND k.expires_at>?
 ORDER BY k.expires_at DESC,k.cert_digest DESC LIMIT 1 FOR UPDATE`, machine, now).Scan(&digest, &leaf)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT k.cert_digest,k.leaf_der
 FROM machine_credentials k JOIN machines m ON m.id=k.machine_id AND m.auth_epoch=k.auth_epoch
 WHERE k.machine_id=? AND k.cert_digest=? AND k.revoked_at IS NULL AND k.expires_at>? FOR UPDATE`,
			machine, cert, now).Scan(&digest, &leaf)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrCredential
	}
	if err != nil {
		return nil, nil, err
	}
	if len(digest) != 32 || len(leaf) == 0 {
		return nil, nil, ErrCredential
	}
	return bytes.Clone(digest), bytes.Clone(leaf), nil
}

// StageReleaseTx compiles an immutable full plan, seals the manifest for the
// selected machine credential, persists the release row, and drops obsolete
// downloadable snapshots. It is shared by API publication and control refresh.
func StageReleaseTx(ctx context.Context, tx *sql.Tx, input StageInput) (StagedRelease, error) {
	if len(input.Machine) != 16 || input.Revision == 0 || len(input.Secret) < 32 ||
		input.Now.IsZero() || !input.Expires.After(input.Now) {
		return StagedRelease{}, ErrInvalid
	}
	certDigest, leaf, err := loadStageCredentialTx(ctx, tx, input.Machine, input.CertDigest, input.Now)
	if err != nil {
		return StagedRelease{}, err
	}
	cert, err := x509.ParseCertificate(leaf)
	if err != nil {
		return StagedRelease{}, ErrCredential
	}
	publicKey, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return StagedRelease{}, ErrCredential
	}
	now := input.Now.UTC().Truncate(time.Second)
	expires := input.Expires.UTC().Truncate(time.Second)
	if !expires.After(now) {
		return StagedRelease{}, ErrInvalid
	}
	plan, requires114, err := buildPlanTx(ctx, tx, input.Machine, input.Revision, now, expires, input.Secret)
	if err != nil {
		return StagedRelease{}, err
	}
	if err = machineresources.ReserveProxy(ctx, tx, input.Machine, input.Revision, plan); err != nil {
		if errors.Is(err, machineresources.ErrConflict) {
			return StagedRelease{}, ruleError("listener_conflict", "机器未允许代理角色或监听端口已被占用", ErrConflict)
		}
		return StagedRelease{}, err
	}
	if err = proxycontrol.StageLeaseBindingsTx(ctx, tx, plan.Access); err != nil {
		return StagedRelease{}, err
	}
	content, err := wires.Marshal(plan)
	if err != nil {
		return StagedRelease{}, ErrInvalid
	}
	contentDigest := sha256.Sum256(content)
	version := &pb.Version{
		Target: targetForMachine(input.Machine), Revision: input.Revision, ContentSha256: contentDigest[:],
	}
	schema := uint32(1)
	if requires114 {
		schema = policy.SingBox114Schema
	}
	manifestBytes, err := wires.Marshal(&artifact.Manifest{
		MachineId: bytes.Clone(input.Machine), Desired: version, SchemaVersion: schema,
		ExpiresAtMs: expires.UnixMilli(), Payload: &artifact.Manifest_Proxy{Proxy: plan},
	})
	if err != nil {
		return StagedRelease{}, ErrInvalid
	}
	manifestDigest := sha256.Sum256(manifestBytes)
	sealed, err := device.SealProxy(manifestBytes, publicKey, input.Machine)
	if err != nil {
		return StagedRelease{}, ErrInvalid
	}
	operationID, err := newRandom16()
	if err != nil {
		return StagedRelease{}, err
	}
	jobID, err := newRandom16()
	if err != nil {
		return StagedRelease{}, err
	}
	artifactID, err := newRandom16()
	if err != nil {
		return StagedRelease{}, err
	}
	instruction := &pb.Instruction{
		JobId: jobID, OperationId: operationID, CoordinatorEpoch: input.Epoch, Phase: pb.Phase_APPLY,
		Desired: version, FullSnapshot: true, ArtifactId: artifactID,
		ArtifactSha256: manifestDigest[:], ExecuteBeforeUnix: expires.Unix(),
	}
	encoded, err := wires.Marshal(instruction)
	if err != nil || len(encoded) > 1024 {
		return StagedRelease{}, ErrInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO singbox_releases
 (operation_id,machine_id,revision,cert_digest,artifact_id,instruction,sealed_artifact,expires_at,first_epoch,last_dispatch_epoch,bindings_indexed,requires_v114)
 VALUES(?,?,?,?,?,?,?,?,?,?,TRUE,?)`, operationID, input.Machine, input.Revision, certDigest, artifactID,
		encoded, sealed, expires, input.Epoch, input.Epoch, requires114)
	if err != nil {
		return StagedRelease{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE singbox_releases SET sealed_artifact=NULL
 WHERE machine_id=? AND revision<? AND sealed_artifact IS NOT NULL`, input.Machine, input.Revision)
	if err != nil {
		return StagedRelease{}, err
	}
	return StagedRelease{
		OperationID: bytes.Clone(operationID), ArtifactID: bytes.Clone(artifactID),
		CertDigest: certDigest, ContentDigest: append([]byte(nil), contentDigest[:]...),
		Instruction: append([]byte(nil), encoded...), ExpiresAt: expires,
	}, nil
}

func loadReleaseStatusTx(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64) (ReleaseStatus, error) {
	var status ReleaseStatus
	var verified sql.NullBool
	var expiresAt, receivedAt string
	var errorCode string
	var expired bool
	var value uint64
	err := tx.QueryRowContext(ctx, `SELECT revision,verified,COALESCE(error_code,''),
 DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),
 COALESCE(DATE_FORMAT(received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),expires_at<=UTC_TIMESTAMP(6)
 FROM singbox_releases WHERE machine_id=? AND revision=?`, machine, revision).
		Scan(&value, &verified, &errorCode, &expiresAt, &receivedAt, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	status.Revision = strconv.FormatUint(value, 10)
	status.ExpiresAt = expiresAt
	status.ReceivedAt = receivedAt
	status.ErrorCode = errorCode
	status.Expired = expired
	status.Verified = verified.Valid && verified.Bool
	status.Pending = !verified.Valid
	switch {
	case status.Pending:
		status.State = "pending"
	case status.Verified && expired:
		status.State = "expired"
	case status.Verified:
		status.State = "verified"
	default:
		status.State = "failed"
	}
	return status, nil
}

func (s *Service) PublishRelease(ctx context.Context, actor, machineID, key string, input ReleaseInput) (ReleaseStatus, error) {
	if !validKey(key) || !validID(actor) || !validID(machineID) {
		return ReleaseStatus{}, ErrInvalid
	}
	ttl := input.ExpiresInSeconds
	if ttl == 0 {
		ttl = defaultReleaseTTL
	}
	if ttl < minReleaseTTL || ttl > maxReleaseTTL {
		return ReleaseStatus{}, ErrInvalid
	}
	machine, err := decodeID(machineID)
	if err != nil {
		return ReleaseStatus{}, ErrInvalid
	}
	digest, err := digestJSON("proxy.release.create", machineID, ttl)
	if err != nil {
		return ReleaseStatus{}, err
	}
	tx, err := begin(ctx, s.db, true)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, true); err != nil {
		return ReleaseStatus{}, err
	}
	if err := lockActor(ctx, tx, actor); err != nil {
		return ReleaseStatus{}, err
	}
	if found, result, err := idempotency(ctx, tx, actor, "proxy.release.create", key, digest); err != nil {
		return ReleaseStatus{}, err
	} else if found {
		gotMachine, revision, err := decodeRevision(result)
		if err != nil || gotMachine != machineID {
			return ReleaseStatus{}, ErrConflict
		}
		return loadReleaseStatusTx(ctx, tx, machine, revision)
	}
	revision, err := s.publishMachineTx(ctx, tx, machine, ttl)
	if err != nil {
		return ReleaseStatus{}, err
	}
	raw, err := encodeRevision(machineID, revision)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err := saveIdempotency(ctx, tx, actor, "proxy.release.create", key, digest, raw); err != nil {
		return ReleaseStatus{}, err
	}
	if err := recordAudit(ctx, tx, actor, "proxy.release.create", machine, digest); err != nil {
		return ReleaseStatus{}, err
	}
	status, err := loadReleaseStatusTx(ctx, tx, machine, revision)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err := tx.Commit(); err != nil {
		return ReleaseStatus{}, err
	}
	return status, nil
}

// publishMachineTx shares all validation and sealed snapshot generation
// between manual releases and preparation of a migration destination.
func (s *Service) publishMachineTx(ctx context.Context, tx *sql.Tx, machine []byte, ttl uint32) (uint64, error) {
	var org []byte
	var lifecycle string
	var capable bool
	err := tx.QueryRowContext(ctx, `SELECT org_id,lifecycle,JSON_CONTAINS(capabilities,'"singbox_v1"')
 FROM machines WHERE id=? AND org_id=UNHEX(?) FOR UPDATE`, machine, PlatformScopeID).Scan(&org, &lifecycle, &capable)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ruleError("machine_unavailable", "节点未注册，不能发布订阅代理", ErrConflict)
	}
	if err != nil {
		return 0, err
	}
	if lifecycle != "enrolled" && lifecycle != "online" && lifecycle != "unknown" {
		return 0, ruleError("machine_unavailable", "节点未注册或已撤销，不能发布订阅代理", ErrConflict)
	}
	if !capable {
		return 0, ruleError("singbox_capability_missing", "节点尚未上报 singbox_v1 能力", ErrConflict)
	}
	var forwardBound int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM forward_control WHERE machine_id=? FOR UPDATE`, machine).Scan(&forwardBound)
	if err != nil {
		return 0, err
	}
	if forwardBound != 0 {
		return 0, ruleError("machine_forward_bound", "节点已绑定正向代理，不能同时发布订阅数据面", ErrConflict)
	}
	var revision, activeRevision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision,active_revision FROM singbox_controls
 WHERE machine_id=? FOR UPDATE`, machine).Scan(&revision, &activeRevision)
	now := time.Now().UTC().Truncate(time.Second)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// Reactivating a machine after stopping its final listener must
		// continue the old sequence so no recorded snapshot can be replayed.
		if err = tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(revision),0) FROM singbox_releases WHERE machine_id=?", machine).Scan(&revision); err != nil {
			return 0, err
		}
		if revision == maxUint64() {
			return 0, ErrConflict
		}
		revision++
		_, err = tx.ExecContext(ctx, `INSERT INTO singbox_controls
 (machine_id,revision,active_revision,ttl_seconds,ready_until,created_at,updated_at)
 VALUES(?,?,0,?,NULL,UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, machine, revision, ttl)
	case err != nil:
		return 0, err
	default:
		if revision == maxUint64() {
			return 0, ruleError("revision_exhausted", "发布版本已耗尽", ErrConflict)
		}
		revision++
		_, err = tx.ExecContext(ctx, `UPDATE singbox_controls SET revision=?,ttl_seconds=?,updated_at=UTC_TIMESTAMP(6)
 WHERE machine_id=?`, revision, ttl, machine)
	}
	if err != nil {
		return 0, err
	}
	if err := PrepareAssignmentTx(ctx, tx, machine, org, revision); err != nil {
		return 0, err
	}
	expires := now.Add(time.Duration(ttl) * time.Second)
	if _, err := StageReleaseTx(ctx, tx, StageInput{
		Machine: machine, Revision: revision, Now: now, Expires: expires, Secret: s.secret,
	}); err != nil {
		if errors.Is(err, ErrCredential) {
			return 0, ruleError("machine_credential_missing", "节点缺少可用的设备证书", ErrConflict)
		}
		return 0, err
	}
	return revision, nil
}

func (s *Service) LatestRelease(ctx context.Context, actor, machineID string) (ReleaseStatus, error) {
	if !validID(actor) || !validID(machineID) {
		return ReleaseStatus{}, ErrInvalid
	}
	machine, err := decodeID(machineID)
	if err != nil {
		return ReleaseStatus{}, ErrInvalid
	}
	tx, err := begin(ctx, s.db, false)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	if err := authorizeStaff(ctx, tx, actor, false); err != nil {
		return ReleaseStatus{}, err
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM singbox_releases
 WHERE machine_id=? ORDER BY revision DESC LIMIT 1`, machine).Scan(&revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	return loadReleaseStatusTx(ctx, tx, machine, revision)
}
