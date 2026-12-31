package proxycontrol

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	"edge.local/platform/contracts/policy"
)

// StageLeaseBindingsTx indexes only the authorizations in this encrypted
// release. Joining the active revision makes staging invisible until the
// worker has verified the release. Keep the previous active revision during
// a rollout, including when a failed candidate is replaced.
func StageLeaseBindingsTx(ctx context.Context, tx *sql.Tx, bundle *access.AccessBundle) error {
	if bundle == nil || len(bundle.AssignmentId) != 16 || bundle.Revision == 0 {
		return errors.New("invalid proxy release identity")
	}
	if _, err := tx.ExecContext(ctx, `DELETE b FROM proxy_lease_bindings b JOIN assignments a ON a.id=b.assignment_id
 WHERE b.assignment_id=? AND b.revision<>a.active_rev AND b.revision<?`, bundle.AssignmentId, bundle.Revision); err != nil {
		return err
	}
	grants := make(map[string]*access.Grant, len(bundle.Grants))
	for _, g := range bundle.Grants {
		grants[string(g.EntitlementId)+string(g.PrincipalId)] = g
	}
	if err := stageReleaseBindings(ctx, tx, bundle, grants); err != nil {
		return err
	}
	const batchSize = 128
	const row = "(?,?,?,?,?,?,?,?,?)"
	var args []any
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO proxy_lease_bindings
 (assignment_id,revision,binding_digest,principal_id,endpoint_id,generation,policy_id,grant_id,valid_until) VALUES `+strings.TrimSuffix(strings.Repeat(row+",", len(args)/9), ","), args...)
		args = args[:0]
		return err
	}
	for _, b := range bundle.Upsert {
		if b.GetAccessPolicy().GetMaxConnections() == 0 && b.GetAccessPolicy().GetMaxDevices() == 0 {
			continue
		}
		g := grants[string(b.EntitlementId)+string(b.PrincipalId)]
		if g == nil {
			g = grants[string(b.EntitlementId)]
		}
		if len(g.GetId()) != 16 || len(b.PrincipalId) != 16 || len(b.AccessPolicyId) != 16 || b.Generation == 0 || len(b.EndpointIds) == 0 {
			return errors.New("missing proxy lease authorization")
		}
		until := time.UnixMilli(min(bundle.ExpiresAtMs, b.ValidUntilMs, g.ValidUntilMs)).UTC()
		for _, ep := range b.EndpointIds {
			if len(ep) != 16 {
				return errors.New("invalid proxy lease endpoint")
			}
			digest := policy.LeaseBinding([16]byte(bundle.AssignmentId), [16]byte(b.PrincipalId), [16]byte(ep), [16]byte(g.Id), [16]byte(b.AccessPolicyId), b.Generation)
			args = append(args, bundle.AssignmentId, bundle.Revision, digest[:], b.PrincipalId, ep, b.Generation, b.AccessPolicyId, g.Id, until)
			if len(args) == 9*batchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}

// The lease index only covers policies with connection/device limits. Keep
// every issued credential separately for readiness and revocation decisions.
// Superseded snapshots may still be held by a disconnected worker.
func stageReleaseBindings(ctx context.Context, tx *sql.Tx, bundle *access.AccessBundle, grants map[string]*access.Grant) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM proxy_release_bindings
 WHERE assignment_id=? AND valid_until<=UTC_TIMESTAMP(6)`, bundle.AssignmentId); err != nil {
		return err
	}
	const size = 128
	args := make([]any, 0, 8*size)
	flush := func() error {
		if len(args) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO proxy_release_bindings
 (assignment_id,revision,principal_id,credential_id,generation,endpoint_id,grant_id,valid_until) VALUES `+
			strings.TrimSuffix(strings.Repeat("(?,?,?,?,?,?,?,?),", len(args)/8), ","), args...)
		args = args[:0]
		return err
	}
	for _, b := range bundle.Upsert {
		g := grants[string(b.EntitlementId)+string(b.PrincipalId)]
		if g == nil {
			g = grants[string(b.EntitlementId)]
		}
		if len(g.GetId()) != 16 || len(b.PrincipalId) != 16 || len(b.CredentialId) != 16 || b.Generation == 0 || len(b.EndpointIds) == 0 {
			return errors.New("missing proxy release authorization")
		}
		until := time.UnixMilli(min(bundle.ExpiresAtMs, b.ValidUntilMs)).UTC()
		for _, ep := range b.EndpointIds {
			if len(ep) != 16 {
				return errors.New("invalid proxy release endpoint")
			}
			args = append(args, bundle.AssignmentId, bundle.Revision, b.PrincipalId, b.CredentialId, b.Generation, ep, g.Id, until)
			if len(args) == 8*size {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}
