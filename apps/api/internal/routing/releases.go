package routing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"edge.local/platform/apps/api/internal/machineresources"
	"edge.local/platform/contracts/device"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	defaultReleaseTTL = 5 * time.Minute
	minReleaseTTL     = 15 * time.Second
	maxReleaseTTL     = 24 * time.Hour
)

type ReleaseInput struct {
	Digest           string
	ExpiresInSeconds uint32
}

type ReleaseStatus struct {
	OperationID string `json:"operation_id"`
	Revision    string `json:"revision"`
	ChangeID    string `json:"change_id"`
	MachineID   string `json:"machine_id"`
	State       string `json:"state"`
	Verified    bool   `json:"verified"`
	Pending     bool   `json:"pending"`
	Expired     bool   `json:"expired"`
	ExpiresAt   string `json:"expires_at"`
	ReceivedAt  string `json:"received_at,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
}

func (s *Service) PublishRelease(ctx context.Context, actor, key, changeID string, input ReleaseInput) (ReleaseStatus, error) {
	if !validID(actor) || !validKey(key) || !validID(changeID) || !validDigest(input.Digest) {
		return ReleaseStatus{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	policy, err := releasePolicy(ctx, tx, actor)
	if err != nil {
		return ReleaseStatus{}, err
	}
	status, err := s.publishReleaseTx(ctx, tx, actor, key, changeID, input, false, policy)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err = tx.Commit(); err != nil {
		return ReleaseStatus{}, err
	}
	return status, nil
}

func (s *Service) publishReleaseTx(ctx context.Context, tx *sql.Tx, actor, key, changeID string, input ReleaseInput, coordinated bool, policy ApprovalPolicy) (ReleaseStatus, error) {
	if !validID(actor) || !validKey(key) || !validID(changeID) || !validDigest(input.Digest) {
		return ReleaseStatus{}, ErrInvalid
	}
	ttl := time.Duration(input.ExpiresInSeconds) * time.Second
	if ttl == 0 {
		ttl = defaultReleaseTTL
	}
	if ttl < minReleaseTTL || ttl > maxReleaseTTL {
		return ReleaseStatus{}, ErrInvalid
	}
	var author, digest []byte
	var state string
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT author_id,plan_digest,state,expires_at<=UTC_TIMESTAMP(6) FROM change_sets
 WHERE id=UNHEX(?) AND kind='routing' FOR UPDATE`, changeID).Scan(&author, &digest, &state, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	requestDigest := sha256.Sum256([]byte("routing.release.publish\x00" + changeID + "\x00" + input.Digest + "\x00" + strconv.FormatUint(uint64(ttl), 10)))
	changeRaw := mustHex(changeID)
	var storedDigest, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='routing.release.publish' AND client_key=? FOR UPDATE`,
		actor, changeRaw, []byte(key)).Scan(&storedDigest, &resultRef)
	if err == nil {
		if !bytes.Equal(storedDigest, requestDigest[:]) || len(resultRef) != 16 {
			return ReleaseStatus{}, ErrConflict
		}
		status, loadErr := loadReleaseByOperationTx(ctx, tx, resultRef)
		return status, loadErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, err
	}
	if (state != "approved" && state != "planned") || expired || !bytes.Equal(digest, mustHex(input.Digest)) {
		return ReleaseStatus{}, ErrConflict
	}
	action := "routing.release.publish"
	switch {
	case policy.CanManage:
		action = "routing.release.superadmin"
	case !policy.Required:
		action = "routing.release.direct"
	default:
		if state != "approved" || bytes.Equal(author, mustHex(actor)) {
			return ReleaseStatus{}, ErrConflict
		}
		approvals, err := lockedApprovalCount(ctx, tx, changeID, digest, author)
		if err != nil {
			return ReleaseStatus{}, err
		}
		if approvals < 2 {
			return ReleaseStatus{}, ErrConflict
		}
	}
	var planID, machine, assignment []byte
	var revision uint64
	err = tx.QueryRowContext(ctx, `SELECT p.plan_id,p.machine_id,r.assignment_id,r.revision
 FROM routing_plan_specs p JOIN router_plans r ON r.id=p.plan_id WHERE p.change_id=UNHEX(?) FOR UPDATE`, changeID).
		Scan(&planID, &machine, &assignment, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	var configRaw []byte
	if err = tx.QueryRowContext(ctx, "SELECT config_ref FROM routing_plan_specs WHERE plan_id=?", planID).Scan(&configRaw); err != nil {
		return ReleaseStatus{}, err
	}
	var config Config
	if err = s.openConfig(changeRaw, configRaw, &config); err != nil {
		return ReleaseStatus{}, err
	}
	if err = requireOriginAuthorization(ctx, tx, config); err != nil {
		return ReleaseStatus{}, err
	}
	plan, err := s.buildPlanTx(ctx, tx, planID)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if (len(plan.Links) > 0 || len(plan.ServiceTunnels) > 0) && !coordinated {
		return ReleaseStatus{}, ErrConflict
	}
	// Every member also passes its own digest, lifecycle and policy check
	// in this transaction. A direct release may start with linked drafts.
	var blocked int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM wireguard_ends l
 JOIN wireguard_ends r ON r.link_id=l.link_id AND r.plan_id<>l.plan_id
 JOIN routing_plan_specs ps ON ps.plan_id=r.plan_id JOIN change_sets c ON c.id=ps.change_id
 WHERE l.plan_id=? AND NOT (c.state IN ('released','committed') OR ((c.state='approved' OR (? AND c.state='planned')) AND c.expires_at>UTC_TIMESTAMP(6)))`, planID, policy.CanPublishDirectly).Scan(&blocked); err != nil {
		return ReleaseStatus{}, err
	}
	if blocked != 0 {
		return ReleaseStatus{}, ErrConflict
	}
	contentRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		return ReleaseStatus{}, ErrInvalid
	}
	contentDigest := sha256.Sum256(contentRaw)
	approved, err := reviewDigest(planID, plan)
	if err != nil || !bytes.Equal(approved, digest) {
		return ReleaseStatus{}, ErrConflict
	}
	if err = guardHostRelease(ctx, tx, machine, changeID, plan); err != nil {
		return ReleaseStatus{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	releaseExpires := now.Add(ttl)
	operationID, _ := randomID()
	artifactID, _ := randomID()
	desired := &control.Version{Target: &control.Target{Module: control.Module_ROUTING, ResourceId: machine, AssignmentId: assignment},
		Revision: revision, ContentSha256: contentDigest[:]}
	instruction := &control.Instruction{JobId: mustRandomID(), OperationId: operationID, Phase: control.Phase_APPLY,
		Desired: desired, FullSnapshot: true, ArtifactId: artifactID, ExecuteBeforeUnix: releaseExpires.Unix(), Routing: plan.Intent}
	instructionRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(instruction)
	if err != nil || len(instructionRaw) > 1024 {
		return ReleaseStatus{}, ErrInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO routing_releases
 (operation_id,machine_id,assignment_id,module,revision,change_id,artifact_id,instruction,expires_at)
 VALUES(?,?,?,2,?,?,?,?,?)`, operationID, machine, assignment, revision, changeRaw, artifactID, instructionRaw, releaseExpires)
	if err != nil {
		return ReleaseStatus{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE routing_releases SET sealed_artifact=NULL
 WHERE machine_id=? AND revision<? AND sealed_artifact IS NOT NULL`, machine, revision)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err = machineresources.ReserveRouting(ctx, tx, machine, assignment, revision, plan); err != nil {
		if errors.Is(err, machineresources.ErrConflict) {
			return ReleaseStatus{}, ErrConflict
		}
		return ReleaseStatus{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE assignments SET desired_rev=?,state=IF(active_rev=0,'preparing',state)
 WHERE id=? AND machine_id=? AND module=2 AND retired_at IS NULL`, revision, assignment, machine)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err = requireOne(result); err != nil {
		return ReleaseStatus{}, err
	}
	result, err = tx.ExecContext(ctx, `UPDATE change_sets SET state='released' WHERE id=UNHEX(?) AND state=?
 AND expires_at>UTC_TIMESTAMP(6)`, changeID, state)
	if err != nil {
		return ReleaseStatus{}, err
	}
	if err = requireOne(result); err != nil {
		return ReleaseStatus{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(?,UNHEX(?),?,'routing.release.publish',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		mustRandomID(), actor, changeRaw, []byte(key), requestDigest[:], operationID)
	if err != nil {
		return ReleaseStatus{}, err
	}
	var org []byte
	if err = tx.QueryRowContext(ctx, `SELECT org_id FROM machines WHERE id=?`, machine).Scan(&org); err != nil {
		return ReleaseStatus{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(?,?,?,?,?,?,?,UTC_TIMESTAMP(6))`,
		mustRandomID(), org, actor, action, operationID, requestID(ctx), contentDigest[:])
	if err != nil {
		return ReleaseStatus{}, err
	}
	return ReleaseStatus{OperationID: hex.EncodeToString(operationID), Revision: strconv.FormatUint(revision, 10),
		ChangeID: changeID, MachineID: hex.EncodeToString(machine), State: "pending", Pending: true,
		ExpiresAt: releaseExpires.Format("2006-01-02T15:04:05.000000Z")}, nil
}

// The review covers the exact compiled BGP and WireGuard content, including
// generated peer identities. Exclude the digest itself from its preimage.
func reviewDigest(planID []byte, plan *artifact.RouterPlan) ([]byte, error) {
	copyPlan := proto.Clone(plan).(*artifact.RouterPlan)
	copyPlan.ApprovedPlanDigest = nil
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(copyPlan)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("edge-router-review-v1\x00"))
	h.Write(planID)
	h.Write(content)
	return h.Sum(nil), nil
}

func (s *Service) refreshReviewTx(ctx context.Context, tx *sql.Tx, planID []byte) ([]byte, error) {
	plan, err := s.buildPlanTx(ctx, tx, planID)
	if err != nil {
		return nil, err
	}
	digest, err := reviewDigest(planID, plan)
	if err != nil {
		return nil, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE change_sets SET plan_digest=? WHERE target_id=? AND kind='routing' AND state='planned'
 AND expires_at>UTC_TIMESTAMP(6) AND NOT EXISTS (SELECT 1 FROM change_approvals WHERE change_id=change_sets.id)`, digest, planID)
	if err != nil {
		return nil, err
	}
	return digest, requireOne(result)
}

func (s *Service) buildPlanTx(ctx context.Context, tx *sql.Tx, planID []byte) (*artifact.RouterPlan, error) {
	var changeID, machine, assignment, configRaw, approvedDigest []byte
	var revision uint64
	var enabled, bgp bool
	var localASN uint32
	var routerRaw []byte
	var fibMode string
	err := tx.QueryRowContext(ctx, `SELECT ps.change_id,ps.machine_id,ps.config_ref,r.assignment_id,r.revision,r.enabled,r.bgp_enabled,
 r.local_asn,r.router_ip,r.fib_mode,c.plan_digest
 FROM routing_plan_specs ps JOIN router_plans r ON r.id=ps.plan_id JOIN change_sets c ON c.id=ps.change_id
 WHERE ps.plan_id=?`, planID).Scan(&changeID, &machine, &configRaw, &assignment, &revision, &enabled, &bgp,
		&localASN, &routerRaw, &fibMode, &approvedDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var config Config
	if err = s.openConfig(changeID, configRaw, &config); err != nil {
		return nil, err
	}
	if config.Enabled != enabled || config.BGPEnabled != bgp || config.LocalASN != localASN || len(routerRaw) != 4 {
		return nil, ErrInvalid
	}
	intent := &control.RoutingIntent{Enabled: enabled, Engine: control.RoutingIntent_BIRD, BgpEnabled: bgp}
	plan := &artifact.RouterPlan{Intent: intent, ApprovedPlanDigest: approvedDigest, LocalAsn: localASN,
		RouterIdV4: bytes.Clone(routerRaw), FibMode: fibMode, OriginPrefixes: cloneStrings(config.OriginPrefixes),
		Ecmp: config.ECMP, EcmpMaxPaths: config.ECMPMaxPaths, RpkiServers: cloneStrings(config.RPKIServers)}
	for _, peer := range config.Peers {
		id, _ := hex.DecodeString(peer.ID)
		local, _ := netip.ParseAddr(peer.LocalIP)
		remote, _ := netip.ParseAddr(peer.PeerIP)
		plan.Peers = append(plan.Peers, &artifact.Peer{Id: id, LocalIp: local.AsSlice(), RemoteIp: remote.AsSlice(),
			PeerAsn: peer.PeerASN, MaxPrefixes: peer.MaxPrefixes, Multihop: peer.Multihop, Password: peer.Password,
			ImportPrefixes: cloneStrings(peer.ImportPrefixes), ExportPrefixes: cloneStrings(peer.ExportPrefixes), Bfd: peer.BFD, ImportFullTable: peer.ImportFullTable})
	}
	if enabled && bgp {
		rows, err := tx.QueryContext(ctx, `SELECT b.id,b.key_generation,b.mtu,l.public_key,l.tunnel_ip,l.port,l.allowed_prefixes,
 r.public_key,r.endpoint_ip,r.port,r.tunnel_ip,COALESCE(pa.id,UNHEX(''))
 FROM backbone_links b JOIN wireguard_ends l ON l.link_id=b.id AND l.plan_id=?
 JOIN wireguard_ends r ON r.link_id=b.id AND r.plan_id<>?
 LEFT JOIN routing_plan_specs ps2 ON ps2.plan_id=r.plan_id
 LEFT JOIN assignments pa ON pa.machine_id=ps2.machine_id AND pa.module=2 AND pa.retired_at IS NULL
 WHERE b.enabled=1 AND b.bgp_enabled=1 ORDER BY b.id`, planID, planID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var linkID, localPublic, tunnelRaw, peerPublic, endpointRaw, prefixRaw, peerAssignment []byte
			var generation uint64
			var mtu uint32
			var localPort, peerPort uint16
			var peerTunnel []byte
			if err := rows.Scan(&linkID, &generation, &mtu, &localPublic, &tunnelRaw, &localPort, &prefixRaw,
				&peerPublic, &endpointRaw, &peerPort, &peerTunnel, &peerAssignment); err != nil {
				return nil, err
			}
			if generation == 0 || len(localPublic) != 32 || len(peerPublic) != 32 || len(endpointRaw) == 0 ||
				len(peerAssignment) != 16 || mtu < 1280 || peerPort == 0 || localPort == 0 || len(peerTunnel) != len(tunnelRaw) {
				return nil, ErrInvalid
			}
			private, public, err := s.wireGuardPrivate(linkID, planID, generation)
			if err != nil || !bytes.Equal(public, localPublic) {
				return nil, ErrInvalid
			}
			tunnel, ok := netip.AddrFromSlice(tunnelRaw)
			if !ok {
				return nil, ErrInvalid
			}
			bits := 128
			if tunnel.Is4() {
				bits = 32
			}
			var peerAllowed []string
			if json.Unmarshal(prefixRaw, &peerAllowed) != nil || len(peerAllowed) == 0 {
				return nil, ErrInvalid
			}
			peer := &control.BackboneLink{LinkId: linkID, PeerRoutingAssignmentId: peerAssignment, KeyGeneration: generation}
			plan.Links = append(plan.Links, &artifact.Link{Intent: peer, PeerPublicKey: peerPublic,
				EndpointIp: endpointRaw, EndpointPort: uint32(peerPort), Mtu: mtu,
				ListenPort: uint32(localPort), PeerTunnelIp: peerTunnel,
				AllowedPrefixes: peerAllowed, LocalAddress: netip.PrefixFrom(tunnel, bits).String(), PrivateKey: private})
			plan.Intent.EnabledWireguardLinks = append(plan.Intent.EnabledWireguardLinks, proto.Clone(peer).(*control.BackboneLink))
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if err = hostPlanTx(ctx, tx, planID, machine, config, plan); err != nil {
		return nil, err
	}
	return plan, nil
}

// FinalizeReleaseTx builds and seals an immutable manifest for the current
// machine key. It is called while the control session transaction holds the
// device row, so renewed credentials can never resurrect an old envelope.
func (s *Service) FinalizeReleaseTx(ctx context.Context, tx *sql.Tx, machine, certDigest []byte, revision, epoch uint64) (*control.Instruction, error) {
	if len(machine) != 16 || len(certDigest) != 32 || revision == 0 || epoch == 0 {
		return nil, ErrInvalid
	}
	var operationID, assignment, changeID, artifactID, sealedCert, instructionRaw, sealed []byte
	var expired bool
	err := tx.QueryRowContext(ctx, `SELECT operation_id,assignment_id,change_id,artifact_id,cert_digest,instruction,sealed_artifact,expires_at<=UTC_TIMESTAMP(6)
 FROM routing_releases WHERE machine_id=? AND revision=? FOR UPDATE`, machine, revision).
		Scan(&operationID, &assignment, &changeID, &artifactID, &sealedCert, &instructionRaw, &sealed, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	instruction := new(control.Instruction)
	if proto.Unmarshal(instructionRaw, instruction) != nil || instruction.Desired == nil || instruction.Desired.Target == nil ||
		instruction.Desired.Target.Module != control.Module_ROUTING || !bytes.Equal(instruction.Desired.Target.ResourceId, machine) ||
		!bytes.Equal(instruction.Desired.Target.AssignmentId, assignment) || instruction.Desired.Revision != revision {
		return nil, ErrInvalid
	}
	if expired || instruction.ExecuteBeforeUnix <= time.Now().Unix() {
		return nil, ErrConflict
	}
	if len(sealed) > 0 && len(instruction.ArtifactSha256) == 32 && bytes.Equal(sealedCert, certDigest) {
		// A new control session may reuse the same envelope. Fetch still
		// requires the epoch that actually dispatched the instruction.
		_, err = tx.ExecContext(ctx, "UPDATE routing_releases SET last_dispatch_epoch=? WHERE operation_id=?", epoch, operationID)
		return instruction, err
	}
	var planID []byte
	err = tx.QueryRowContext(ctx, `SELECT plan_id FROM routing_plan_specs WHERE change_id=?`, changeID).Scan(&planID)
	if err != nil {
		return nil, err
	}
	plan, err := s.buildPlanTx(ctx, tx, planID)
	if err != nil {
		return nil, err
	}
	contentRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(plan)
	if err != nil {
		return nil, err
	}
	content := sha256.Sum256(contentRaw)
	if !bytes.Equal(content[:], instruction.Desired.ContentSha256) {
		return nil, ErrInvalid
	}
	var leaf []byte
	err = tx.QueryRowContext(ctx, `SELECT leaf_der FROM machine_credentials WHERE machine_id=? AND cert_digest=?
 AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6)`, machine, certDigest).Scan(&leaf)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(leaf)
	if err != nil {
		return nil, ErrInvalid
	}
	publicKey, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalid
	}
	manifestRaw, err := proto.MarshalOptions{Deterministic: true}.Marshal(&artifact.Manifest{MachineId: machine, Desired: instruction.Desired,
		SchemaVersion: 1, ExpiresAtMs: instruction.ExecuteBeforeUnix * 1000, Payload: &artifact.Manifest_Routing{Routing: plan}})
	if err != nil || len(manifestRaw) > 4<<20 {
		return nil, ErrInvalid
	}
	sealed, err = device.SealProxy(manifestRaw, publicKey, machine)
	if err != nil {
		return nil, ErrInvalid
	}
	artifactDigest := sha256.Sum256(manifestRaw)
	instruction.ArtifactSha256 = artifactDigest[:]
	if instruction.CoordinatorEpoch == 0 {
		instruction.CoordinatorEpoch = epoch
	}
	if instruction.ExecuteBeforeUnix <= time.Now().Unix() {
		return nil, ErrConflict
	}
	instructionRaw, err = proto.MarshalOptions{Deterministic: true}.Marshal(instruction)
	if err != nil || len(instructionRaw) > 1024 {
		return nil, ErrInvalid
	}
	_, err = tx.ExecContext(ctx, `UPDATE routing_releases SET cert_digest=?,instruction=?,sealed_artifact=?,
 first_epoch=IFNULL(LEAST(first_epoch,?),?),last_dispatch_epoch=GREATEST(IFNULL(last_dispatch_epoch,0),?)
 WHERE operation_id=? AND machine_id=?`, certDigest, instructionRaw, sealed, epoch, epoch, epoch, operationID, machine)
	if err != nil {
		return nil, err
	}
	return instruction, nil
}

const releaseColumns = `SELECT operation_id,revision,change_id,machine_id,verified,
 COALESCE(DATE_FORMAT(expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(DATE_FORMAT(received_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),error_code,expires_at<=UTC_TIMESTAMP(6)
 FROM routing_releases`

func loadReleaseByOperationTx(ctx context.Context, tx *sql.Tx, operationID []byte) (ReleaseStatus, error) {
	return scanRelease(tx.QueryRowContext(ctx, releaseColumns+" WHERE operation_id=?", operationID))
}

func scanRelease(row interface{ Scan(...any) error }) (ReleaseStatus, error) {
	var status ReleaseStatus
	var rawOperation, rawChange, rawMachine []byte
	var revision uint64
	var verified sql.NullBool
	var receivedAt string
	var errCode sql.NullString
	var expired bool
	err := row.Scan(&rawOperation, &revision, &rawChange, &rawMachine, &verified, &status.ExpiresAt, &receivedAt, &errCode, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return ReleaseStatus{}, ErrNotFound
	}
	if err != nil {
		return ReleaseStatus{}, err
	}
	status.OperationID = hex.EncodeToString(rawOperation)
	status.ChangeID = hex.EncodeToString(rawChange)
	status.MachineID = hex.EncodeToString(rawMachine)
	status.Revision = strconv.FormatUint(revision, 10)
	status.Verified = verified.Valid && verified.Bool
	status.Pending = !verified.Valid && !expired
	status.Expired, status.ReceivedAt = expired, receivedAt
	if errCode.Valid {
		status.ErrorCode = errCode.String
	}
	switch {
	case status.Pending:
		status.State = "pending"
	case !verified.Valid && expired:
		status.State = "expired"
	case status.Verified:
		status.State = "verified"
	default:
		status.State = "failed"
	}
	return status, nil
}

func (s *Service) LatestRelease(ctx context.Context, actor, machineID string) (ReleaseStatus, error) {
	if !validID(actor) || !validID(machineID) {
		return ReleaseStatus{}, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return ReleaseStatus{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return ReleaseStatus{}, err
	}
	return scanRelease(tx.QueryRowContext(ctx, releaseColumns+
		" WHERE machine_id=UNHEX(?) ORDER BY revision DESC LIMIT 1", machineID))
}

func (s *Service) ListReleases(ctx context.Context, actor, machineID string) ([]ReleaseStatus, error) {
	if !validID(actor) || !validID(machineID) {
		return nil, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, releaseColumns+
		" WHERE machine_id=UNHEX(?) ORDER BY revision DESC LIMIT 100", machineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ReleaseStatus, 0)
	for rows.Next() {
		status, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, rows.Err()
}

// Rollback starts a new change from a prior immutable plan
// revision. It never reuses an old signature or an expired sealed artifact.
func (s *Service) Rollback(ctx context.Context, actor, key, changeID, targetRevision, reason string, ttl time.Duration) (Change, error) {
	if !validID(actor) || !validKey(key) || !validID(changeID) || targetRevision == "" || len(targetRevision) > 20 ||
		targetRevision[0] < '1' || targetRevision[0] > '9' || !validReason(reason) || ttl < time.Minute || ttl > 7*24*time.Hour {
		return Change{}, ErrInvalid
	}
	target, err := strconv.ParseUint(targetRevision, 10, 64)
	if err != nil || target == 0 {
		return Change{}, ErrInvalid
	}
	tx, err := s.begin(ctx, true)
	if err != nil {
		return Change{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return Change{}, err
	}
	var machine, targetChange, targetSealed []byte
	var linked bool
	err = tx.QueryRowContext(ctx, `SELECT src.machine_id,dst.change_id,dst.config_ref,
 EXISTS(SELECT 1 FROM (SELECT plan_id FROM wireguard_ends UNION ALL SELECT plan_id FROM routing_service_ends) w JOIN router_plans rp ON rp.id=w.plan_id
 WHERE rp.assignment_id=a.id AND (rp.id IN (src.plan_id,dst.plan_id) OR rp.revision=a.active_rev))
 FROM routing_plan_specs src JOIN router_plans current_plan ON current_plan.id=src.plan_id
 JOIN assignments a ON a.id=current_plan.assignment_id AND a.retired_at IS NULL
 JOIN router_plans target_plan ON target_plan.assignment_id=a.id AND target_plan.revision=?
 JOIN routing_plan_specs dst ON dst.plan_id=target_plan.id
 JOIN routing_releases rel ON rel.change_id=dst.change_id AND rel.verified=1
 WHERE src.change_id=UNHEX(?)`, target, changeID).Scan(&machine, &targetChange, &targetSealed, &linked)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	// Link keys and allowed prefixes are approved as a pair. Copying a
	// single BGP config would silently remove the WireGuard side.
	if linked {
		return Change{}, ErrLinkedRollback
	}
	var config Config
	if err = s.openConfig(targetChange, targetSealed, &config); err != nil {
		return Change{}, err
	}
	if err = preserveHostRollback(ctx, tx, machine, &config); err != nil {
		return Change{}, err
	}
	machineText := hex.EncodeToString(machine)
	_ = tx.Rollback()
	return s.CreateChange(ctx, actor, key, machineText, config, ttl)
}
