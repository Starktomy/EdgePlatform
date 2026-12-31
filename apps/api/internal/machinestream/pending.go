package machinestream

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

type pendingWork struct {
	probe, forward, singbox, routing, cdn bool
}

// A reconnect may need an existing verified release. A failed receipt must
// wait for its retry window unless the key changed or the lease needs renewal.
const proxyDue = ` AND (r.operation_id IS NULL OR r.cert_digest<>? OR r.bindings_indexed=FALSE
 OR (f.revision>? AND (r.verified IS NULL OR r.verified=1))
 OR (r.verified=0 AND r.received_at<=UTC_TIMESTAMP(6)-INTERVAL 5 SECOND)
 OR r.expires_at<=UTC_TIMESTAMP(6)+INTERVAL `

const forwardCandidate = ` FROM forward_control f LEFT JOIN forward_releases r
 ON r.machine_id=f.machine_id AND r.revision=f.revision
 WHERE f.id=1 AND f.machine_id=?` + proxyDue + `30 SECOND)`

const singboxCandidate = ` FROM singbox_controls f LEFT JOIN singbox_releases r
 ON r.machine_id=f.machine_id AND r.revision=f.revision
 WHERE f.machine_id=? AND (? OR (f.revision<>? AND (r.requires_v114=FALSE OR r.operation_id IS NULL)))` + proxyDue + `LEAST(f.ttl_seconds DIV 3,30) SECOND)`

const probeCandidate = ` FROM machine_probes p JOIN jobs j ON j.id=p.job_id
 WHERE p.machine_id=m.id AND j.org_id=m.org_id AND p.received_at IS NULL
 AND j.state IN ('queued','running') AND j.decision IS NULL`

// Inspect only advertised capabilities in a single nonlocking read. These
// results are hints. Only the subsequent locked session transaction can
// authorize a dispatch, seal an artifact or retire an expired probe.
func (s *Service) pendingTasks(ctx context.Context, c *session) (pendingWork, error) {
	var work pendingWork
	var micros int64
	var query strings.Builder
	query.WriteString(leaseQuery)
	dest := []any{&micros}
	var args []any
	add := func(found *bool, candidate string, values ...any) {
		query.WriteString(", EXISTS(SELECT 1")
		query.WriteString(candidate)
		query.WriteString(")")
		args = append(args, values...)
		dest = append(dest, found)
	}
	add(&work.probe, probeCandidate)
	if c.proxyPending == nil {
		if c.forwardProxy {
			add(&work.forward, forwardCandidate, c.machine, c.cert, c.proxyRevision)
		}
		if c.singbox {
			add(&work.singbox, singboxCandidate, c.machine, c.singbox114, c.singboxWithheldRev, c.cert, c.proxyRevision)
		}
	}
	if c.routing && c.routingPending == nil {
		add(&work.routing, routingCandidate, c.machine, c.routingRevision)
	}
	if c.cdn && c.cdnPending == nil {
		add(&work.cdn, cdnCandidate, c.machine, c.cdnRevision)
	}
	query.WriteString(currentOwner)
	err := s.db.QueryRowContext(ctx, query.String(), append(args, s.scope(c)...)...).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return pendingWork{}, errStale
	}
	if err != nil {
		return pendingWork{}, err
	}
	if micros <= 0 {
		return pendingWork{}, errExpired
	}
	return work, nil
}
