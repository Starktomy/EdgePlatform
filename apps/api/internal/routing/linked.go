package routing

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

type LinkedRelease struct {
	ChangeID string          `json:"change_id"`
	Members  []ReleaseStatus `json:"members"`
}

type LinkedRollback struct {
	LinkID  string   `json:"link_id"`
	Changes []Change `json:"changes"`
}

// PublishLinkedRelease activates the complete WireGuard peer set in
// one database transaction. If any member lacks required approval, expired, or changed
// after review, no member is released.
func (s *Service) PublishLinkedRelease(ctx context.Context, actor, key, changeID, digest string,
	peerDigests map[string]string, ttl time.Duration) (LinkedRelease, error) {
	if !validID(actor) || !validKey(key) || !validID(changeID) || !validDigest(digest) ||
		len(peerDigests) == 0 || len(peerDigests) > 64 || ttl < minReleaseTTL || ttl > maxReleaseTTL {
		return LinkedRelease{}, ErrInvalid
	}
	digests := make(map[string]string, len(peerDigests)+1)
	digests[changeID] = digest
	for id, value := range peerDigests {
		if !validID(id) || id == changeID || !validDigest(value) {
			return LinkedRelease{}, ErrInvalid
		}
		if _, duplicate := digests[id]; duplicate {
			return LinkedRelease{}, ErrInvalid
		}
		digests[id] = value
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return LinkedRelease{}, err
	}
	defer tx.Rollback()
	policy, err := releasePolicy(ctx, tx, actor)
	if err != nil {
		return LinkedRelease{}, err
	}
	// Traverse the entire connected component. Starting from a leaf must not
	// allow the middle router to change a second link without its other peer.
	rows, err := tx.QueryContext(ctx, `WITH RECURSIVE connected(plan_id) AS (
 SELECT plan_id FROM routing_plan_specs WHERE change_id=UNHEX(?)
 UNION DISTINCT
 SELECT IF(link.left_plan=connected.plan_id,link.right_plan,link.left_plan) FROM connected
 JOIN (`+allLinks+`) link ON link.left_plan=connected.plan_id OR link.right_plan=connected.plan_id
 )
 SELECT LOWER(HEX(ps.change_id)) FROM connected JOIN routing_plan_specs ps ON ps.plan_id=connected.plan_id
 WHERE ps.change_id<>UNHEX(?) LIMIT 65`, changeID, changeID)
	if err != nil {
		return LinkedRelease{}, err
	}
	expected := make(map[string]bool)
	for rows.Next() {
		var peer string
		if err = rows.Scan(&peer); err != nil {
			rows.Close()
			return LinkedRelease{}, err
		}
		expected[peer] = true
	}
	if err = rows.Close(); err != nil {
		return LinkedRelease{}, err
	}
	if err = rows.Err(); err != nil {
		return LinkedRelease{}, err
	}
	if len(expected) == 0 || len(expected) != len(peerDigests) {
		return LinkedRelease{}, ErrConflict
	}
	for peer := range expected {
		if _, ok := peerDigests[peer]; !ok {
			return LinkedRelease{}, ErrConflict
		}
	}
	ids := make([]string, 0, len(digests))
	for id := range digests {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	members := make([]ReleaseStatus, 0, len(ids))
	for _, id := range ids {
		status, publishErr := s.publishReleaseTx(ctx, tx, actor, key, id,
			ReleaseInput{Digest: digests[id], ExpiresInSeconds: uint32(ttl / time.Second)}, true, policy)
		if publishErr != nil {
			if errors.Is(publishErr, ErrConflict) && len(ids) > 1 {
				return LinkedRelease{}, ErrConflict
			}
			return LinkedRelease{}, publishErr
		}
		members = append(members, status)
	}
	if err = tx.Commit(); err != nil {
		return LinkedRelease{}, err
	}
	return LinkedRelease{ChangeID: changeID, Members: members}, nil
}

// RollbackLinked creates the complete replacement peer set and binds it to a
// fresh WireGuard link in one transaction. Both new drafts follow the active review policy
// when published together through PublishLinkedRelease.
func (s *Service) RollbackLinked(ctx context.Context, actor, key, changeID, targetRevision, peerChangeID,
	peerTargetRevision, reason string, ttl time.Duration) (LinkedRollback, error) {
	if !validID(actor) || !validKey(key) || !validID(changeID) || !validID(peerChangeID) || changeID == peerChangeID ||
		!validReason(reason) || ttl < time.Minute || ttl > 7*24*time.Hour {
		return LinkedRollback{}, ErrInvalid
	}
	versionA, err := strconv.ParseUint(targetRevision, 10, 64)
	if err != nil || versionA == 0 {
		return LinkedRollback{}, ErrInvalid
	}
	versionB, err := strconv.ParseUint(peerTargetRevision, 10, 64)
	if err != nil || versionB == 0 {
		return LinkedRollback{}, ErrInvalid
	}
	tx, err := s.begin(ctx, false)
	if err != nil {
		return LinkedRollback{}, err
	}
	defer tx.Rollback()
	if err = authorizeNetwork(ctx, tx, actor); err != nil {
		return LinkedRollback{}, err
	}
	type target struct {
		machine, plan, change, configRaw []byte
		config                           Config
	}
	loadTarget := func(currentChange string, revision uint64) (target, error) {
		var result target
		err := tx.QueryRowContext(ctx, `SELECT current.machine_id,target_plan.id,target.change_id,target.config_ref
 FROM routing_plan_specs current
 JOIN router_plans current_plan ON current_plan.id=current.plan_id
 JOIN assignments assignment ON assignment.id=current_plan.assignment_id AND assignment.retired_at IS NULL
 JOIN router_plans target_plan ON target_plan.assignment_id=assignment.id AND target_plan.revision=?
 JOIN routing_plan_specs target ON target.plan_id=target_plan.id
 JOIN routing_releases release_record ON release_record.change_id=target.change_id AND release_record.verified=1
 WHERE current.change_id=UNHEX(?) FOR UPDATE`, revision, currentChange).Scan(
			&result.machine, &result.plan, &result.change, &result.configRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return target{}, ErrNotFound
		}
		if err != nil {
			return target{}, err
		}
		if err = s.openConfig(result.change, result.configRaw, &result.config); err != nil {
			return target{}, err
		}
		if err = preserveHostRollback(ctx, tx, result.machine, &result.config); err != nil {
			return target{}, err
		}
		return result, nil
	}
	var leftTarget, rightTarget target
	if changeID <= peerChangeID {
		leftTarget, err = loadTarget(changeID, versionA)
		if err != nil {
			return LinkedRollback{}, err
		}
		rightTarget, err = loadTarget(peerChangeID, versionB)
		if err != nil {
			return LinkedRollback{}, err
		}
	} else {
		rightTarget, err = loadTarget(peerChangeID, versionB)
		if err != nil {
			return LinkedRollback{}, err
		}
		leftTarget, err = loadTarget(changeID, versionA)
		if err != nil {
			return LinkedRollback{}, err
		}
	}
	if bytes.Equal(leftTarget.machine, rightTarget.machine) {
		return LinkedRollback{}, ErrConflict
	}
	// A pair-only rollback cannot safely reconstruct additional WireGuard legs.
	var ends int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+allEnds+`) w
 WHERE plan_id IN (?,?)`, leftTarget.plan, rightTarget.plan).Scan(&ends); err != nil {
		return LinkedRollback{}, err
	}
	if ends != 2 {
		return LinkedRollback{}, ErrLinkedRollback
	}
	type linkLeg struct {
		endpoint, tunnel, allowed []byte
		port                      uint32
	}
	var mtu uint32
	var service bool
	var leftLeg, rightLeg linkLeg
	err = tx.QueryRowContext(ctx, `SELECT b.mtu,b.service,
 l.endpoint_ip,l.port,l.tunnel_ip,l.allowed_prefixes,
 r.endpoint_ip,r.port,r.tunnel_ip,r.allowed_prefixes
 FROM (`+allLinks+`) b
 JOIN (`+allEnds+`) l ON l.link_id=b.id AND l.plan_id=?
 JOIN (`+allEnds+`) r ON r.link_id=b.id AND r.plan_id=? LIMIT 1 FOR UPDATE`,
		leftTarget.plan, rightTarget.plan).
		Scan(&mtu, &service, &leftLeg.endpoint, &leftLeg.port, &leftLeg.tunnel, &leftLeg.allowed,
			&rightLeg.endpoint, &rightLeg.port, &rightLeg.tunnel, &rightLeg.allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return LinkedRollback{}, ErrLinkedRollback
	}
	if err != nil {
		return LinkedRollback{}, err
	}
	left, err := s.createChangeTx(ctx, tx, actor, key, hex.EncodeToString(leftTarget.machine), leftTarget.config, ttl)
	if err != nil {
		return LinkedRollback{}, err
	}
	right, err := s.createChangeTx(ctx, tx, actor, key, hex.EncodeToString(rightTarget.machine), rightTarget.config, ttl)
	if err != nil {
		return LinkedRollback{}, err
	}
	newLeftPlan := mustHex(left.PlanID)
	newRightPlan := mustHex(right.PlanID)
	if bytes.Compare(newLeftPlan, newRightPlan) > 0 {
		newLeftPlan, newRightPlan = newRightPlan, newLeftPlan
		leftLeg, rightLeg = rightLeg, leftLeg
		leftTarget, rightTarget = rightTarget, leftTarget
	}
	// A retried idempotent call reaches existing drafts and skips duplicate link
	// creation only when the replacement pair is already bound.
	linkTable, endTable := "backbone_links", "wireguard_ends"
	if service {
		linkTable, endTable = "routing_service_links", "routing_service_ends"
	}
	var boundLinkID string
	err = tx.QueryRowContext(ctx, `SELECT LOWER(HEX(id)) FROM `+linkTable+` WHERE left_plan=? AND right_plan=? FOR UPDATE`,
		newLeftPlan, newRightPlan).Scan(&boundLinkID)
	if errors.Is(err, sql.ErrNoRows) {
		linkID, randomErr := randomID()
		if randomErr != nil {
			return LinkedRollback{}, randomErr
		}
		if service {
			_, err = tx.ExecContext(ctx, `INSERT INTO routing_service_links(id,left_plan,right_plan,mtu,key_generation)
 VALUES(?,?,?,?,1)`, linkID, newLeftPlan, newRightPlan, mtu)
			if err != nil {
				return LinkedRollback{}, err
			}
		} else if _, err = tx.ExecContext(ctx, `INSERT INTO backbone_links
 (id,left_plan,right_plan,enabled,bgp_enabled,mtu,cost,key_generation) VALUES(?,?,?,1,1,?,100,1)`,
			linkID, newLeftPlan, newRightPlan, mtu); err != nil {
			return LinkedRollback{}, err
		}
		for _, leg := range []struct {
			plan, machine, endpoint, tunnel, allowed []byte
			port                                     uint32
		}{
			{newLeftPlan, leftTarget.machine, leftLeg.endpoint, leftLeg.tunnel, leftLeg.allowed, leftLeg.port},
			{newRightPlan, rightTarget.machine, rightLeg.endpoint, rightLeg.tunnel, rightLeg.allowed, rightLeg.port},
		} {
			var public []byte
			var keyErr error
			if service {
				public, keyErr = hostWorkerKey(ctx, tx, leg.machine)
			} else {
				_, public, keyErr = s.wireGuardPrivate(linkID, leg.plan, 1)
			}
			if keyErr != nil {
				return LinkedRollback{}, keyErr
			}
			endpoint, ok := netip.AddrFromSlice(leg.endpoint)
			tunnel, tunnelOK := netip.AddrFromSlice(leg.tunnel)
			if !ok || !tunnelOK {
				return LinkedRollback{}, ErrInvalid
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO `+endTable+`
 (id,link_id,plan_id,public_key,endpoint_ip,port,tunnel_ip,allowed_prefixes,left_plan,right_plan)
 VALUES(?,?,?,?,?,?,?,?,?,?)`, mustRandomID(), linkID, leg.plan, public, endpoint.AsSlice(), leg.port,
				tunnel.AsSlice(), leg.allowed, newLeftPlan, newRightPlan); err != nil {
				return LinkedRollback{}, err
			}
		}
		for _, planID := range [][]byte{newLeftPlan, newRightPlan} {
			digest, refreshErr := s.refreshReviewTx(ctx, tx, planID)
			if refreshErr != nil {
				return LinkedRollback{}, refreshErr
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO platform_audit
 (id,org_id,principal,action,resource_id,request_id,after_digest,recorded_at)
 SELECT ?,machine.org_id,?,'routing.link.rollback',?,?,?,UTC_TIMESTAMP(6)
 FROM routing_plan_specs spec JOIN machines machine ON machine.id=spec.machine_id WHERE spec.plan_id=?`,
				mustRandomID(), actor, linkID, requestID(ctx), digest, planID)
			if err != nil {
				return LinkedRollback{}, err
			}
		}
		boundLinkID = hex.EncodeToString(linkID)
	} else if err != nil {
		return LinkedRollback{}, err
	}
	left, err = loadChangeTx(ctx, tx, left.ID)
	if err != nil {
		return LinkedRollback{}, err
	}
	right, err = loadChangeTx(ctx, tx, right.ID)
	if err != nil {
		return LinkedRollback{}, err
	}
	if err = tx.Commit(); err != nil {
		return LinkedRollback{}, err
	}
	return LinkedRollback{LinkID: boundLinkID, Changes: []Change{left, right}}, nil
}
