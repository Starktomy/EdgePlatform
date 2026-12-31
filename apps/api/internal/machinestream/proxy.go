package machinestream

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"edge.local/platform/apps/api/internal/machineresources"
	"errors"
	"time"

	"edge.local/platform/apps/api/internal/commerce"
	"edge.local/platform/apps/api/internal/metering"
	"edge.local/platform/apps/api/internal/proxycontrol"
	"edge.local/platform/contracts/device"
	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	pb "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/policy"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const proxyValidity = 2 * time.Minute

var proxyMarshal = proto.MarshalOptions{Deterministic: true}

func proxyTarget(machine []byte) *pb.Target {
	return &pb.Target{Module: pb.Module_PROXY, ResourceId: machine, AssignmentId: machine}
}

// The account transaction increments the desired version while holding this
// same row. Holding it during compilation gives each published version one
// immutable view of the account store.
func (s *Service) nextProxyRelease(ctx context.Context, c *session) (*pb.Instruction, error) {
	c.expirePending(time.Now().Unix())
	if c.proxyPending != nil {
		return nil, nil
	}
	var instruction *pb.Instruction
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		var revision uint64
		var httpPort, socksPort uint32
		err := tx.QueryRowContext(ctx, `SELECT revision,http_port,socks_port
 FROM forward_control WHERE id=1 AND machine_id=? FOR UPDATE`, c.machine).Scan(&revision, &httpPort, &socksPort)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		instruction, err = selectProxyRelease(ctx, tx, c, revision, httpPort, socksPort)
		return err
	})
	if err != nil || instruction == nil {
		return nil, err
	}
	c.proxyPending = instruction
	c.proxyRevision = instruction.Desired.Revision
	return instruction, nil
}

func selectProxyRelease(ctx context.Context, tx *sql.Tx, c *session, revision uint64, httpPort, socksPort uint32) (*pb.Instruction, error) {
	var encoded, recipient []byte
	var refresh, retry bool
	var verified sql.NullBool
	err := tx.QueryRowContext(ctx, `SELECT instruction,cert_digest,
 (expires_at<=UTC_TIMESTAMP(6)+INTERVAL 30 SECOND OR bindings_indexed=FALSE),
 verified,COALESCE(received_at<=UTC_TIMESTAMP(6)-INTERVAL 5 SECOND,FALSE)
 FROM forward_releases WHERE machine_id=? AND revision=? FOR UPDATE`, c.machine, revision).
		Scan(&encoded, &recipient, &refresh, &verified, &retry)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A new account change already advanced the desired revision.
	case err != nil:
		return nil, err
	case refresh || !bytes.Equal(recipient, c.cert) || verified.Valid && !verified.Bool && retry:
		if _, err := tx.ExecContext(ctx, "UPDATE forward_control SET revision=revision+1 WHERE id=1"); err != nil {
			return nil, err
		}
		revision++
	default:
		if revision <= c.proxyRevision || verified.Valid && !verified.Bool {
			return nil, nil
		}
		var instruction pb.Instruction
		if err := proto.Unmarshal(encoded, &instruction); err != nil {
			return nil, err
		}
		_, err := tx.ExecContext(ctx, "UPDATE forward_releases SET last_dispatch_epoch=? WHERE operation_id=?", c.wire.Epoch, instruction.OperationId)
		return &instruction, err
	}
	return compileProxyRelease(ctx, tx, c, revision, httpPort, socksPort)
}

func prepareForwardAssignmentTx(ctx context.Context, tx *sql.Tx, machine, org []byte, revision uint64) error {
	var state string
	var active uint64
	err := tx.QueryRowContext(ctx, `SELECT state,active_rev FROM assignments
 WHERE id=? AND org_id=? AND machine_id=? AND module=4 AND resource_id=? AND retired_at IS NULL FOR UPDATE`,
		machine, org, machine, machine).Scan(&state, &active)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = tx.ExecContext(ctx, `INSERT INTO assignments
 (id,org_id,machine_id,module,resource_id,desired_rev,active_rev,state)
 VALUES(?,?,?,4,?,?,0,'preparing')`, machine, org, machine, machine, revision)
		return err
	}
	if err != nil {
		return err
	}
	nextState := state
	if active == 0 || state == "failed" {
		nextState = "preparing"
	}
	_, err = tx.ExecContext(ctx, `UPDATE assignments SET desired_rev=?,state=? WHERE id=?`, revision, nextState, machine)
	return err
}

func compileProxyRelease(ctx context.Context, tx *sql.Tx, c *session, revision uint64, httpPort, socksPort uint32) (*pb.Instruction, error) {
	var der []byte
	if err := tx.QueryRowContext(ctx, "SELECT leaf_der FROM machine_credentials WHERE cert_digest=? AND machine_id=?", c.cert, c.machine).Scan(&der); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	key, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errIdentity
	}
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(proxyValidity)
	if err = prepareForwardAssignmentTx(ctx, tx, c.machine, c.org, revision); err != nil {
		return nil, err
	}
	plan, err := forwardPlan(ctx, tx, c.machine, revision, httpPort, socksPort, now, expires)
	if err != nil {
		return nil, err
	}
	if err = machineresources.ReserveProxy(ctx, tx, c.machine, revision, plan); err != nil {
		return nil, err
	}
	if err = proxycontrol.StageLeaseBindingsTx(ctx, tx, plan.Access); err != nil {
		return nil, err
	}
	content, err := proxyMarshal.Marshal(plan)
	if err != nil {
		return nil, err
	}
	contentDigest := sha256.Sum256(content)
	version := &pb.Version{Target: proxyTarget(c.machine), Revision: revision, ContentSha256: contentDigest[:]}
	manifest, err := proxyMarshal.Marshal(&artifact.Manifest{
		MachineId: c.machine, Desired: version, SchemaVersion: 1, ExpiresAtMs: expires.UnixMilli(),
		Payload: &artifact.Manifest_Proxy{Proxy: plan},
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(manifest)
	sealed, err := device.SealProxy(manifest, key, c.machine)
	if err != nil {
		return nil, err
	}
	instruction := &pb.Instruction{
		JobId: releaseID(), OperationId: releaseID(), CoordinatorEpoch: c.wire.Epoch,
		Phase: pb.Phase_APPLY, Desired: version, FullSnapshot: true,
		ArtifactId: releaseID(), ArtifactSha256: digest[:], ExecuteBeforeUnix: expires.Unix(),
	}
	encoded, err := proxyMarshal.Marshal(instruction)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO forward_releases
 (operation_id,machine_id,revision,cert_digest,artifact_id,instruction,sealed_artifact,expires_at,first_epoch,last_dispatch_epoch,bindings_indexed)
 VALUES (?,?,?,?,?,?,?,?,?,?,TRUE)`, instruction.OperationId, c.machine, revision, c.cert, instruction.ArtifactId,
		encoded, sealed, expires, c.wire.Epoch, c.wire.Epoch)
	if err != nil {
		return nil, err
	}
	// Keep the historical receipt metadata without accumulating snapshots of
	// superseded credentials. Only the latest release has a downloadable body.
	_, err = tx.ExecContext(ctx, `UPDATE forward_releases SET sealed_artifact=NULL
 WHERE machine_id=? AND revision<? AND sealed_artifact IS NOT NULL`, c.machine, revision)
	return instruction, err
}

func releaseID() []byte {
	id := make([]byte, 16)
	rand.Read(id)
	return id
}

func forwardPlan(ctx context.Context, tx *sql.Tx, machine []byte, revision uint64, httpPort, socksPort uint32, now, expires time.Time) (*artifact.ProxyPlan, error) {
	endpointID := func(protocol string) []byte {
		digest := sha256.Sum256(append(append([]byte("edge/local-forward/"), machine...), protocol...))
		return digest[:16]
	}
	httpID, socksID := endpointID("http"), endpointID("socks5")
	inbound := func(id []byte, protocol string, port uint32) *artifact.Inbound {
		return &artifact.Inbound{
			EndpointId: id, RealmId: machine, Protocol: protocol,
			LinkTransport: "tcp", SecurityMode: "none", RequireDisconnect: true,
			Listener: &artifact.Listener{Address: []byte{127, 0, 0, 1}, Port: port, Transport: artifact.Listener_TCP},
		}
	}
	bundle := &access.AccessBundle{AssignmentId: machine, Revision: revision, FullSnapshot: true, ExpiresAtMs: expires.UnixMilli()}
	grants := make(map[string]*access.Grant)
	rows, err := tx.QueryContext(ctx, `SELECT p.id,p.entitlement_id,p.login_key,v.generation,v.material_ref,
 TIMESTAMPDIFF(MICROSECOND,'1970-01-01 00:00:00',LEAST(v.valid_until,c.valid_until)) DIV 1000,
 (SELECT pp.id FROM proxy_policies pp WHERE pp.principal_id=p.id ORDER BY pp.revision DESC LIMIT 1)
 FROM proxy_principals p JOIN credential_versions v ON v.principal_id=p.id AND v.credential_id=p.id
 JOIN entitlements e ON e.id=p.entitlement_id AND e.project_id=p.project_id AND e.kind=p.kind
 JOIN contracts c ON c.id=e.contract_id AND c.project_id=e.project_id
 WHERE p.kind='forward' AND p.realm_id=UNHEX(?) AND e.state='active' AND c.state='active'
 AND c.valid_until>UTC_TIMESTAMP(6) AND v.revoked_at IS NULL AND v.valid_until>UTC_TIMESTAMP(6)
 ORDER BY p.id LIMIT ?`, commerce.ForwardRealmID, policy.MaxForwardAccounts+1)
	if err != nil {
		return nil, err
	}
	type forwardAccount struct {
		id, entitlement, verifier, policyID []byte
		username                            string
		generation                          uint64
		until                               int64
	}
	accounts := make([]forwardAccount, 0)
	for rows.Next() {
		var account forwardAccount
		if err := rows.Scan(&account.id, &account.entitlement, &account.username,
			&account.generation, &account.verifier, &account.until, &account.policyID); err != nil {
			rows.Close()
			return nil, err
		}
		if len(account.policyID) != 0 && len(account.policyID) != 16 {
			rows.Close()
			return nil, errors.New("invalid forward access policy reference")
		}
		accounts = append(accounts, account)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	policyIDs := make([][]byte, 0, len(accounts))
	for _, account := range accounts {
		policyIDs = append(policyIDs, account.policyID)
	}
	policies, err := proxycontrol.LoadPoliciesTx(ctx, tx, policyIDs)
	if err != nil {
		return nil, err
	}
	for _, account := range accounts {
		if len(bundle.Upsert) == policy.MaxForwardAccounts {
			return nil, errors.New("forward account snapshot exceeds worker capacity")
		}
		right := account.entitlement
		grant := grants[string(right)]
		if grant == nil {
			var grantErr error
			grant, grantErr = metering.AllocateGrantTx(ctx, tx, machine, right, now, expires)
			if grantErr != nil {
				return nil, grantErr
			}
			if grant == nil {
				continue
			}
			grants[string(right)] = grant
			bundle.Grants = append(bundle.Grants, grant)
		}
		var embedded *access.AccessPolicy
		if len(account.policyID) == 16 {
			var key [16]byte
			copy(key[:], account.policyID)
			embedded = policies[key]
			if embedded == nil {
				return nil, errors.New("forward access policy is missing")
			}
		}
		bundle.Upsert = append(bundle.Upsert, &access.Binding{
			PrincipalId: account.id, CredentialId: account.id, EntitlementId: right,
			Generation: account.generation, RealmId: machine,
			AccessPolicyId: bytes.Clone(account.policyID),
			AccessPolicy:   embedded,
			EndpointIds:    [][]byte{httpID, socksID}, ValidFromMs: now.Add(-5 * time.Second).UnixMilli(), ValidUntilMs: account.until,
			Identity: &access.Binding_Login{Login: &access.ForwardLogin{
				Username: account.username, AllowedProtocols: []string{"http", "socks5"},
				Material: &access.ForwardLogin_SealedVerifier{SealedVerifier: account.verifier},
			}},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	plan := &artifact.ProxyPlan{
		Inbounds: []*artifact.Inbound{inbound(httpID, "http", httpPort), inbound(socksID, "socks5", socksPort)},
		Access:   bundle,
	}
	if err := proxycontrol.ApplyEgressTx(ctx, tx, machine, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// ProxyArtifact is called only after mTLS and credential authorization. The
// database also checks the exact lease that dispatched this encrypted body.
func (s *Service) ProxyArtifact(ctx context.Context, machine, cert []byte, req *pb.ArtifactRequest) ([]byte, error) {
	w := req.GetSession()
	if len(req.GetArtifactId()) != 16 || req.GetOffset() != 0 || w.GetEpoch() == 0 || len(w.GetSessionId()) != 16 ||
		!proto.Equal(req.GetTarget(), proxyTarget(machine)) {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy artifact request")
	}
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT r.sealed_artifact FROM forward_releases r
 JOIN forward_control f ON f.id=1 AND f.machine_id=r.machine_id
 JOIN machine_sessions s ON s.machine_id=r.machine_id AND s.cert_digest=r.cert_digest
 JOIN machines m ON m.id=s.machine_id AND m.session_epoch=s.epoch AND m.lifecycle='online'
 JOIN machine_credentials k ON k.cert_digest=s.cert_digest AND k.machine_id=m.id AND k.auth_epoch=m.auth_epoch
 WHERE r.artifact_id=? AND r.machine_id=? AND r.cert_digest=? AND r.last_dispatch_epoch=s.epoch
 AND s.session_id=? AND s.epoch=? AND s.owner_api=?
 AND r.sealed_artifact IS NOT NULL AND r.expires_at>UTC_TIMESTAMP(6)
 AND s.lease_until>UTC_TIMESTAMP(6) AND k.revoked_at IS NULL AND k.expires_at>UTC_TIMESTAMP(6)`,
		req.ArtifactId, machine, cert, w.SessionId, w.Epoch, s.owner).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return s.singboxArtifact(ctx, machine, cert, req)
	}
	if err != nil {
		return nil, status.Error(codes.Unavailable, "proxy artifact unavailable")
	}
	return data, nil
}

func (s *Service) proxyReceipt(ctx context.Context, c *session, r *pb.Result) (*pb.ControlFrame, error) {
	if len(r.GetReceiptId()) != 16 {
		return nil, status.Error(codes.InvalidArgument, "invalid proxy receipt ID")
	}
	ack := &pb.ReceiptAck{ReceiptId: r.ReceiptId, Disposition: pb.Disposition_QUARANTINE}
	err := s.active(ctx, c, false, func(tx *sql.Tx) error {
		singboxRelease := false
		if c.singbox && len(r.OperationId) == 16 {
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM singbox_releases
 WHERE operation_id=? AND machine_id=?)`, r.OperationId, c.machine).Scan(&singboxRelease); err != nil {
				return err
			}
		}
		var err error
		if singboxRelease {
			ack.Disposition, err = recordSingboxReceipt(ctx, tx, c, r)
		} else {
			ack.Disposition, err = recordProxyReceipt(ctx, tx, c, r)
		}
		return err
	})
	if err != nil {
		var duplicate *mysql.MySQLError
		if !errors.As(err, &duplicate) || duplicate.Number != 1062 {
			return nil, err
		}
		ack.Disposition = pb.Disposition_QUARANTINE
	}
	if c.proxyPending != nil && bytes.Equal(c.proxyPending.OperationId, r.OperationId) &&
		ack.Disposition != pb.Disposition_QUARANTINE {
		c.proxyPending = nil
	}
	return &pb.ControlFrame{Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}, nil
}

func recordProxyReceipt(ctx context.Context, tx *sql.Tx, c *session, r *pb.Result) (pb.Disposition, error) {
	if !c.forwardProxy || len(r.OperationId) != 16 || r.ExecutedUnderEpoch == 0 ||
		r.ExecutedUnderEpoch > c.wire.Epoch || !proto.Equal(r.GetRequested().GetTarget(), proxyTarget(c.machine)) {
		return pb.Disposition_QUARANTINE, nil
	}
	var current uint64
	if err := tx.QueryRowContext(ctx, "SELECT revision FROM forward_control WHERE id=1 AND machine_id=? FOR UPDATE", c.machine).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return pb.Disposition_SUPERSEDED, nil
		}
		return pb.Disposition_RETRY, err
	}
	var encoded, receipt, previous []byte
	var first, last, revision, storedEpoch uint64
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT instruction,revision,first_epoch,last_dispatch_epoch,receipt_id,result_digest,
 COALESCE(executed_under_epoch,0),expires_at<=UTC_TIMESTAMP(6)
 FROM forward_releases WHERE operation_id=? AND machine_id=? FOR UPDATE`, r.OperationId, c.machine).
		Scan(&encoded, &revision, &first, &last, &receipt, &previous, &storedEpoch, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return pb.Disposition_QUARANTINE, nil
	}
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	var instruction pb.Instruction
	if err := proto.Unmarshal(encoded, &instruction); err != nil {
		return pb.Disposition_RETRY, err
	}
	if r.ExecutedUnderEpoch < first || r.ExecutedUnderEpoch > last || r.CoordinatorEpoch != first ||
		revision != r.Requested.Revision || revision > current || !validProxyReceipt(r, &instruction) {
		return pb.Disposition_QUARANTINE, nil
	}
	raw, err := proxyMarshal.Marshal(r)
	if err != nil {
		return pb.Disposition_QUARANTINE, err
	}
	digest := sha256.Sum256(raw)
	if bytes.Equal(r.ReceiptId, receipt) {
		if bytes.Equal(previous, digest[:]) {
			return pb.Disposition_DUPLICATE, nil
		}
		return pb.Disposition_QUARANTINE, nil
	}
	if r.ExecutedUnderEpoch == storedEpoch {
		return pb.Disposition_QUARANTINE, nil
	}
	if r.ExecutedUnderEpoch < storedEpoch || expired {
		return pb.Disposition_SUPERSEDED, nil
	}
	verified := r.State == pb.ResultState_VERIFIED
	_, err = tx.ExecContext(ctx, `UPDATE forward_releases
 SET receipt_id=?,result_digest=?,verified=?,executed_under_epoch=?,received_at=UTC_TIMESTAMP(6) WHERE operation_id=?`,
		r.ReceiptId, digest[:], verified, r.ExecutedUnderEpoch, r.OperationId)
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	if verified {
		_, err = tx.ExecContext(ctx, `UPDATE forward_control f JOIN forward_releases r ON r.operation_id=?
 SET f.active_revision=r.revision,f.ready_until=IF(r.revision=f.revision,r.expires_at,f.ready_until)
 WHERE f.id=1 AND f.machine_id=r.machine_id AND f.active_revision<=r.revision`, r.OperationId)
		if err == nil {
			err = recordActiveProxyVersion(ctx, tx, c.machine, instruction.Desired)
		}
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE forward_control SET ready_until=NULL WHERE id=1 AND active_revision=?", revision)
	}
	if err != nil {
		return pb.Disposition_RETRY, err
	}
	if err = machineresources.Settle(ctx, tx, instruction.Desired, verified); err != nil {
		return pb.Disposition_RETRY, err
	}
	return pb.Disposition_STORED, nil
}

// Older verified receipts may advance observed state without declaring
// the current desired release ready. Never split a version from its digest.
func recordActiveProxyVersion(ctx context.Context, tx *sql.Tx, machine []byte, v *pb.Version) error {
	_, err := tx.ExecContext(ctx, `UPDATE assignments SET active_rev=?,active_digest=?,state=IF(desired_rev=?,'active',state)
 WHERE id=? AND machine_id=? AND resource_id=? AND module=4 AND retired_at IS NULL
 AND active_rev<=? AND desired_rev>=?`, v.Revision, v.ContentSha256, v.Revision, machine, machine, machine, v.Revision, v.Revision)
	return err
}

func validProxyReceipt(r *pb.Result, i *pb.Instruction) bool {
	if !proto.Equal(r.Requested, i.Desired) || len(r.BackboneKeys) != 0 {
		return false
	}
	switch r.State {
	case pb.ResultState_VERIFIED:
		return r.ErrorCode == "" && proto.Equal(r.Active, i.Desired) &&
			bytes.Equal(r.EvidenceSha256, i.Desired.ContentSha256) &&
			r.GetAccess().GetAccessRevision() == i.Desired.Revision &&
			bytes.Equal(r.GetAccess().GetActiveDigest(), i.Desired.ContentSha256)
	case pb.ResultState_FAILED:
		return r.ErrorCode != "" && len(r.ErrorCode) <= 64 &&
			(r.Active == nil || proto.Equal(r.Active.Target, i.Desired.Target))
	default:
		return false
	}
}
