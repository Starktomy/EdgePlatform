package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"time"
)

type Change struct {
	ID            string      `json:"id"`
	PlanID        string      `json:"plan_id"`
	MachineID     string      `json:"machine_id"`
	AssignmentID  string      `json:"assignment_id"`
	Revision      string      `json:"revision"`
	BaseRevision  string      `json:"base_revision"`
	Digest        string      `json:"digest"`
	Risk          string      `json:"risk"`
	AuthorID      string      `json:"author_id"`
	State         string      `json:"state"`
	ExpiresAt     string      `json:"expires_at"`
	ApprovalCount uint32      `json:"approval_count"`
	Approvals     []Approval  `json:"approvals,omitempty"`
	Config        PlanSummary `json:"config"`
	CreatedAt     string      `json:"created_at"`
}

type Approval struct {
	ID         string `json:"id"`
	ReviewerID string `json:"reviewer_id"`
	Decision   string `json:"decision"`
	DecidedAt  string `json:"decided_at"`
}

type Plan struct {
	ChangeID     string      `json:"change_id"`
	ID           string      `json:"id"`
	MachineID    string      `json:"machine_id"`
	AssignmentID string      `json:"assignment_id"`
	Revision     string      `json:"revision"`
	State        string      `json:"state"`
	Enabled      bool        `json:"enabled"`
	BGPEnabled   bool        `json:"bgp_enabled"`
	LocalASN     uint32      `json:"local_asn"`
	RouterID     string      `json:"router_id"`
	FIBMode      string      `json:"fib_mode"`
	Config       PlanSummary `json:"config"`
}

func (s *Service) CreateChange(ctx context.Context, actor, key, machineID string, config Config, ttl time.Duration) (Change, error) {
	if !validID(actor) || !validKey(key) || !validID(machineID) || ttl < time.Minute || ttl > 7*24*time.Hour {
		return Change{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Change{}, err
	}
	defer tx.Rollback()
	change, err := s.createChangeTx(ctx, tx, actor, key, machineID, config, ttl)
	if err != nil {
		return Change{}, err
	}
	if err = tx.Commit(); err != nil {
		return Change{}, err
	}
	return change, nil
}

func (s *Service) createChangeTx(ctx context.Context, tx *sql.Tx, actor, key, machineID string, config Config, ttl time.Duration) (Change, error) {
	if !validID(actor) || !validKey(key) || !validID(machineID) || ttl < time.Minute || ttl > 7*24*time.Hour {
		return Change{}, ErrInvalid
	}
	config, summary, configDigest, err := normalizeConfig(config)
	if err != nil {
		return Change{}, err
	}
	machine, err := hex.DecodeString(machineID)
	if err != nil || len(machine) != 16 {
		return Change{}, ErrInvalid
	}
	requestDigest := sha256.Sum256(append(append([]byte("routing.change.create\x00"), machine...), configDigest[:]...))
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return Change{}, err
	}
	var storedDigest, resultRef []byte
	err = tx.QueryRowContext(ctx, `SELECT request_digest,result_ref FROM idempotency_keys
 WHERE actor_id=UNHEX(?) AND scope_id=? AND action_key='routing.change.create' AND client_key=? FOR UPDATE`,
		actor, machine, []byte(key)).Scan(&storedDigest, &resultRef)
	if err == nil {
		if !bytes.Equal(storedDigest, requestDigest[:]) || len(resultRef) != 16 {
			return Change{}, ErrConflict
		}
		change, loadErr := loadChangeTx(ctx, tx, hex.EncodeToString(resultRef))
		return change, loadErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Change{}, err
	}

	var org []byte
	var lifecycle string
	err = tx.QueryRowContext(ctx, `SELECT org_id,lifecycle FROM machines WHERE id=? AND lifecycle IN ('enrolled','online','unknown') FOR UPDATE`, machine).Scan(&org, &lifecycle)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	// An offline node or an abandoned review must not lock the machine
	// permanently. A dispatched release has its own execution deadline.
	if _, err = tx.ExecContext(ctx, `UPDATE change_sets c JOIN routing_plan_specs p ON p.change_id=c.id
 LEFT JOIN routing_releases rr ON rr.change_id=c.id
 SET c.state='expired'
 WHERE p.machine_id=? AND c.kind='routing' AND
 ((c.state IN ('planned','approved') AND c.expires_at<=UTC_TIMESTAMP(6)) OR
 (c.state='released' AND rr.verified IS NULL AND rr.expires_at<=UTC_TIMESTAMP(6)))`, machine); err != nil {
		return Change{}, err
	}
	var pending int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM change_sets c JOIN routing_plan_specs p ON p.change_id=c.id
 WHERE p.machine_id=? AND c.kind='routing' AND c.state IN ('planned','approved','released') LIMIT 1 FOR UPDATE`, machine).Scan(&pending)
	if err == nil {
		return Change{}, ErrConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Change{}, err
	}
	if err = requireOriginAuthorization(ctx, tx, config); err != nil {
		return Change{}, err
	}

	var assignment []byte
	err = tx.QueryRowContext(ctx, `SELECT id FROM assignments WHERE machine_id=? AND module=2 AND retired_at IS NULL FOR UPDATE`, machine).Scan(&assignment)
	if errors.Is(err, sql.ErrNoRows) {
		assignment, err = randomID()
		if err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO assignments(id,org_id,machine_id,module,resource_id,desired_rev,state)
 VALUES(?,?,?,2,?,0,'planned')`, assignment, org, machine, machine)
		}
	}
	if err != nil {
		if isDuplicate(err) {
			return Change{}, ErrConflict
		}
		return Change{}, err
	}
	var revision uint64
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0)+1 FROM router_plans WHERE assignment_id=?`, assignment).Scan(&revision); err != nil {
		return Change{}, err
	}
	if revision == 0 || revision == ^uint64(0) {
		return Change{}, ErrConflict
	}
	planID, err := randomID()
	if err != nil {
		return Change{}, err
	}
	routerIP := netip.MustParseAddr(config.RouterID).As4()
	_, err = tx.ExecContext(ctx, `INSERT INTO router_plans(id,assignment_id,revision,enabled,engine,bgp_enabled,local_asn,router_ip,fib_mode,module)
 VALUES(?,?,?,?,'bird',?,?,?,?,2)`, planID, assignment, revision, config.Enabled, config.BGPEnabled,
		config.LocalASN, routerIP[:], config.FIBMode)
	if err != nil {
		if isDuplicate(err) {
			return Change{}, ErrConflict
		}
		return Change{}, err
	}
	importID, err := randomID()
	if err != nil {
		return Change{}, err
	}
	exportID, err := randomID()
	if err != nil {
		return Change{}, err
	}
	for _, item := range []struct {
		id, direction, name string
	}{{hex.EncodeToString(importID), "import", "managed-import"}, {hex.EncodeToString(exportID), "export", "managed-export"}} {
		_, err = tx.ExecContext(ctx, `INSERT INTO route_policies(id,plan_id,direction,name,rules,default_action)
 VALUES(UNHEX(?),?,?,?,JSON_OBJECT('version',1),'reject')`, item.id, planID, item.direction, item.name)
		if err != nil {
			return Change{}, err
		}
	}
	changeID, err := randomID()
	if err != nil {
		return Change{}, err
	}
	changeIDHex := hex.EncodeToString(changeID)
	for index := range config.Peers {
		peerRaw, randomErr := randomID()
		if randomErr != nil {
			return Change{}, randomErr
		}
		config.Peers[index].ID = hex.EncodeToString(peerRaw)
		if index < len(summary.Peers) {
			summary.Peers[index].ID = config.Peers[index].ID
		}
	}
	for _, peer := range config.Peers {
		peerID, decodeErr := hex.DecodeString(peer.ID)
		if decodeErr != nil {
			return Change{}, ErrInvalid
		}
		local, _ := netip.ParseAddr(peer.LocalIP)
		remote, _ := netip.ParseAddr(peer.PeerIP)
		family := uint32(4)
		if remote.Is6() {
			family = 6
		}
		authRef := []byte("routing-config:" + changeIDHex)
		if peer.Password == "" {
			authRef = nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO bgp_peers(id,plan_id,peer_asn,family,local_ip,peer_ip,multihop,max_prefixes,import_id,export_id,auth_ref,enabled)
 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, peerID, planID, peer.PeerASN, family, local.AsSlice(), remote.AsSlice(),
			peer.Multihop, peer.MaxPrefixes, importID, exportID, authRef, config.BGPEnabled)
		if err != nil {
			return Change{}, err
		}
		if peer.BFD {
			bfdID, _ := randomID()
			_, err = tx.ExecContext(ctx, `INSERT INTO bfd_profiles(id,peer_id,tx_ms,rx_ms,multiplier) VALUES(?,?,300,300,5)`, bfdID, peerID)
			if err != nil {
				return Change{}, err
			}
		}
	}
	expires := time.Now().UTC().Truncate(time.Microsecond).Add(ttl)
	_, err = tx.ExecContext(ctx, `INSERT INTO change_sets(id,kind,target_id,base_rev,plan_digest,risk,author_id,state,expires_at,audience)
 VALUES(?, 'routing', ?, ?, ?, 'high', UNHEX(?), 'planned', ?, 'staff')`,
		changeID, planID, revision-1, configDigest[:], actor, expires)
	if err != nil {
		return Change{}, err
	}
	sealed, err := s.sealConfig(changeID, config)
	if err != nil {
		return Change{}, err
	}
	summaryRaw, err := json.Marshal(summary)
	if err != nil {
		return Change{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO routing_plan_specs(change_id,plan_id,machine_id,config_ref,summary,created_at)
 VALUES(?,?,?,?,?,UTC_TIMESTAMP(6))`, changeID, planID, machine, sealed, summaryRaw)
	if err != nil {
		return Change{}, err
	}
	approvalDigest, err := s.refreshReviewTx(ctx, tx, planID)
	if err != nil {
		return Change{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO idempotency_keys(id,actor_id,scope_id,action_key,client_key,request_digest,result_ref,expires_at)
 VALUES(?,UNHEX(?),?,'routing.change.create',?,?,?,UTC_TIMESTAMP(6)+INTERVAL 1 DAY)`,
		mustRandomID(), actor, machine, []byte(key), requestDigest[:], changeID)
	if err != nil {
		if isDuplicate(err) {
			return Change{}, ErrConflict
		}
		return Change{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(?, ?, ?, 'routing.change.create', ?, ?, ?, UTC_TIMESTAMP(6))`,
		mustRandomID(), org, actor, changeID, requestID(ctx), approvalDigest)
	if err != nil {
		return Change{}, err
	}
	return loadChangeTx(ctx, tx, changeIDHex)
}

func requireOriginAuthorization(ctx context.Context, tx *sql.Tx, config Config) error {
	if len(config.OriginPrefixes) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT prefix,prefix_len,max_len FROM prefix_authorizations
 WHERE origin_asn=? AND expires_at>UTC_TIMESTAMP(6) LOCK IN SHARE MODE`, config.LocalASN)
	if err != nil {
		return err
	}
	defer rows.Close()
	var authorized []struct {
		prefix netip.Prefix
		max    uint32
	}
	for rows.Next() {
		var raw []byte
		var length, maximum uint32
		if err := rows.Scan(&raw, &length, &maximum); err != nil {
			return err
		}
		addr, ok := netip.AddrFromSlice(raw)
		if !ok || length > 128 {
			continue
		}
		authorized = append(authorized, struct {
			prefix netip.Prefix
			max    uint32
		}{netip.PrefixFrom(addr.Unmap(), int(length)).Masked(), maximum})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, raw := range config.OriginPrefixes {
		requested := netip.MustParsePrefix(raw)
		covered := false
		for _, origin := range authorized {
			if requested.Addr().Is4() == origin.prefix.Addr().Is4() && origin.prefix.Bits() <= requested.Bits() &&
				uint32(requested.Bits()) <= origin.max && origin.prefix.Contains(requested.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return ErrConflict
		}
	}
	return nil
}

// Preserve historical decisions for audit, but count only reviewers who
// still have an active global network grant on the exact plan being applied.
const activeNetworkApprovals = `SELECT COUNT(DISTINCT a.reviewer_id)
 FROM change_approvals a JOIN identities i ON i.id=a.reviewer_id AND i.audience=a.audience
 JOIN staff_roles r ON r.identity_id=i.id AND r.audience=i.audience
 WHERE a.audience='staff' AND a.decision='approve' AND i.state='active'
 AND r.role_key IN ('network','superadmin') AND r.scope_id=UNHEX(REPEAT('00',16))
 AND (r.valid_until IS NULL OR r.valid_until>UTC_TIMESTAMP(6))`

func lockedApprovalCount(ctx context.Context, tx *sql.Tx, changeID string, digest, author []byte) (uint32, error) {
	var count uint32
	err := tx.QueryRowContext(ctx, activeNetworkApprovals+`
 AND a.change_id=UNHEX(?) AND a.plan_digest=? AND a.reviewer_id<>? LOCK IN SHARE MODE`,
		changeID, digest, author).Scan(&count)
	return count, err
}

func (s *Service) ApproveChange(ctx context.Context, actor, changeID, expectedDigest, decision, reason string) (Change, error) {
	if !validID(actor) || !validID(changeID) || !validDigest(expectedDigest) || decision != "approve" && decision != "reject" ||
		!validReason(reason) {
		return Change{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return Change{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return Change{}, err
	}
	var author []byte
	var digest []byte
	var state string
	var expired bool
	err = tx.QueryRowContext(ctx, `SELECT author_id,plan_digest,state,expires_at<=UTC_TIMESTAMP(6) FROM change_sets
 WHERE id=UNHEX(?) AND kind='routing' FOR UPDATE`, changeID).Scan(&author, &digest, &state, &expired)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	if (state != "planned" && state != "approved") || expired || !bytes.Equal(digest, mustHex(expectedDigest)) || bytes.Equal(author, mustHex(actor)) {
		return Change{}, ErrConflict
	}
	if state == "approved" {
		// A replacement reviewer may act only after a previously approved
		// change has lost its quorum. Keep the original decisions intact.
		count, err := lockedApprovalCount(ctx, tx, changeID, digest, author)
		if err != nil {
			return Change{}, err
		}
		if count >= 2 {
			return Change{}, ErrConflict
		}
	}
	var existingDecision string
	err = tx.QueryRowContext(ctx, `SELECT decision FROM change_approvals WHERE change_id=UNHEX(?) AND reviewer_id=UNHEX(?) AND plan_digest=?`,
		changeID, actor, digest).Scan(&existingDecision)
	if err == nil {
		if existingDecision != decision {
			return Change{}, ErrConflict
		}
		change, loadErr := loadChangeTx(ctx, tx, changeID)
		if loadErr == nil {
			_ = tx.Commit()
		}
		return change, loadErr
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Change{}, err
	}
	approvalID := mustRandomID()
	_, err = tx.ExecContext(ctx, `INSERT INTO change_approvals(id,change_id,reviewer_id,plan_digest,decision,decided_at,audience)
 VALUES(?,?,?,?,?,UTC_TIMESTAMP(6),'staff')`, approvalID, mustHex(changeID), mustHex(actor), digest, decision)
	if err != nil {
		return Change{}, err
	}
	nextState := state
	if decision == "reject" {
		nextState = "rejected"
	} else {
		approvals, err := lockedApprovalCount(ctx, tx, changeID, digest, author)
		if err != nil {
			return Change{}, err
		}
		if approvals >= 2 {
			nextState = "approved"
		} else {
			nextState = "planned"
		}
	}
	if nextState != state {
		_, err = tx.ExecContext(ctx, `UPDATE change_sets SET state=? WHERE id=UNHEX(?) AND state=?`, nextState, changeID, state)
		if err != nil {
			return Change{}, err
		}
	}
	var org []byte
	_ = tx.QueryRowContext(ctx, `SELECT m.org_id FROM machines m JOIN routing_plan_specs p ON p.machine_id=m.id WHERE p.change_id=UNHEX(?)`, changeID).Scan(&org)
	_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit(id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 VALUES(?,COALESCE(?,UNHEX(REPEAT('00',16))),?,?,?,?,?,UTC_TIMESTAMP(6))`,
		mustRandomID(), org, actor, "routing.change."+decision, mustHex(changeID), requestID(ctx), digest)
	if err != nil {
		return Change{}, err
	}
	if err = tx.Commit(); err != nil {
		return Change{}, err
	}
	return s.GetChange(ctx, actor, changeID)
}

func (s *Service) GetChange(ctx context.Context, actor, changeID string) (Change, error) {
	if !validID(actor) || !validID(changeID) {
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
	return loadChangeTx(ctx, tx, changeID)
}

func loadChangeTx(ctx context.Context, tx *sql.Tx, changeID string) (Change, error) {
	var change Change
	var revision, base, approvals uint64
	var digest, author string
	var machine, plan, assignment []byte
	var state, risk, expires, created string
	var summaryRaw []byte
	err := tx.QueryRowContext(ctx, `SELECT LOWER(HEX(c.id)),LOWER(HEX(c.plan_digest)),LOWER(HEX(c.author_id)),c.state,c.risk,
 COALESCE(DATE_FORMAT(c.expires_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 COALESCE(DATE_FORMAT(p.created_at,'%Y-%m-%dT%H:%i:%s.%fZ'),''),
 c.target_id,c.base_rev,r.revision,r.assignment_id,p.machine_id,p.summary,
 IF(c.state IN ('planned','approved'),
 (`+activeNetworkApprovals+` AND a.change_id=c.id AND a.plan_digest=c.plan_digest AND a.reviewer_id<>c.author_id),
 (SELECT COUNT(DISTINCT a.reviewer_id) FROM change_approvals a WHERE a.change_id=c.id AND a.decision='approve' AND a.reviewer_id<>c.author_id))
 FROM change_sets c JOIN routing_plan_specs p ON p.change_id=c.id AND p.plan_id=c.target_id
 JOIN router_plans r ON r.id=p.plan_id
 WHERE c.id=UNHEX(?) AND c.kind='routing'`, changeID).Scan(&change.ID, &digest, &author, &state, &risk, &expires, &created,
		&plan, &base, &revision, &assignment, &machine, &summaryRaw, &approvals)
	if errors.Is(err, sql.ErrNoRows) {
		return Change{}, ErrNotFound
	}
	if err != nil {
		return Change{}, err
	}
	change.PlanID, change.AuthorID, change.MachineID = hex.EncodeToString(plan), author, hex.EncodeToString(machine)
	change.AssignmentID, change.Revision, change.BaseRevision = hex.EncodeToString(assignment), strconv.FormatUint(revision, 10), strconv.FormatUint(base, 10)
	change.Digest, change.State, change.Risk = digest, state, risk
	change.ExpiresAt, change.CreatedAt, change.ApprovalCount = expires, created, uint32(approvals)
	if state == "approved" && approvals < 2 {
		change.State = "planned"
	}
	if (state == "planned" || state == "approved") && expires < time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") {
		change.State = "expired"
	}
	if err = json.Unmarshal(summaryRaw, &change.Config); err != nil {
		return Change{}, ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT LOWER(HEX(id)),LOWER(HEX(reviewer_id)),decision,
 COALESCE(DATE_FORMAT(decided_at,'%Y-%m-%dT%H:%i:%s.%fZ'),'') FROM change_approvals
 WHERE change_id=UNHEX(?) ORDER BY decided_at,id`, changeID)
	if err != nil {
		return Change{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var item Approval
		if err := rows.Scan(&item.ID, &item.ReviewerID, &item.Decision, &item.DecidedAt); err != nil {
			return Change{}, err
		}
		change.Approvals = append(change.Approvals, item)
	}
	return change, rows.Err()
}

func (s *Service) ListChanges(ctx context.Context, actor, machineID string) ([]Change, error) {
	if !validID(actor) || machineID != "" && !validID(machineID) {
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
	query := `SELECT LOWER(HEX(c.id)) FROM change_sets c JOIN routing_plan_specs p ON p.change_id=c.id
 WHERE c.kind='routing' ORDER BY p.created_at DESC LIMIT 100`
	args := []any{}
	if machineID != "" {
		query = `SELECT LOWER(HEX(c.id)) FROM change_sets c JOIN routing_plan_specs p ON p.change_id=c.id
 WHERE p.machine_id=UNHEX(?) AND c.kind='routing' ORDER BY p.created_at DESC LIMIT 100`
		args = append(args, machineID)
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err = rows.Close(); err != nil {
		return nil, err
	}
	changes := make([]Change, 0, len(ids))
	for _, id := range ids {
		change, err := loadChangeTx(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		changes = append(changes, change)
	}
	return changes, nil
}

func mustRandomID() []byte {
	value, _ := randomID()
	return value
}

func mustHex(value string) []byte {
	raw, _ := hex.DecodeString(value)
	return raw
}
