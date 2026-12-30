package worker

import (
	"crypto/sha256"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

const maxReturnsPerBatch = 128

// The worker owns this set under Worker.mu. A previous process may have
// crashed between a transfer and its next durable usage sample. Never assert
// that a recovered grant's balance is final on the basis of its ledger alone.
func (w *Worker) trackReturnsLocked(plans []quotaGrantPlan) {
	if w.returns == nil {
		w.returns = make(map[[16]byte]quotaGrantPlan)
	}
	for _, plan := range plans {
		if prior, ok := w.returns[plan.id]; !plan.recovered && !plan.sealed && (!ok || plan.until > prior.until) {
			w.returns[plan.id] = plan
		}
	}
}

// Seal under the same debit lock as HTTP, SOCKS and sing-box before taking
// the final traffic snapshot. Reports use separate, later sequence numbers.
func (w *Worker) captureUsageLocked(now time.Time) error {
	var returns []*control.GrantReturn
	for id, plan := range w.returns {
		if plan.until > now.UnixMilli() {
			continue
		}
		limit := w.quotas[id]
		if limit == nil {
			continue
		}
		remaining, sealed := limit.Seal(plan.until, now)
		if !sealed {
			continue
		}
		if remaining == 0 {
			delete(w.returns, id)
			continue
		}
		returns = append(returns, &control.GrantReturn{
			GrantId: id[:], EntitlementId: plan.entitlement[:], PeriodId: plan.period[:],
			ValidUntilMs: plan.until, RemainingUnits: remaining,
		})
	}
	if err := w.captureTrafficLocked(now); err != nil {
		return err
	}
	for len(returns) > 0 {
		n := min(len(returns), maxReturnsPerBatch)
		if err := w.persistReturnsLocked(returns[:n], now); err != nil {
			return err
		}
		for _, report := range returns[:n] {
			delete(w.returns, [16]byte(report.GrantId))
		}
		returns = returns[n:]
	}
	return nil
}

func (w *Worker) persistReturnsLocked(reports []*control.GrantReturn, now time.Time) error {
	active := w.result.GetActive()
	if active.GetTarget().GetModule() != control.Module_PROXY || len(active.Target.AssignmentId) != 16 || active.Revision == 0 {
		return errInvalid
	}
	payload, err := proto.Marshal(&control.UsageLines{GrantReturns: reports})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	batch := &control.UsageBatch{
		BatchId: randomBytes(16), AssignmentId: active.Target.AssignmentId,
		MeterEpoch: w.usage.epoch, Sequence: w.usage.nextSeq,
		FromUnixMs: now.UnixMilli() - 1, ToUnixMs: now.UnixMilli(),
		Payload: payload, PayloadSha256: sum[:], PolicyRevision: active.Revision,
	}
	// A crash between these writes leaves capacity frozen, never reusable
	// locally after the control plane has received the return.
	if err := w.quotaLedger.seal(reports, w.usage.epoch, batch.Sequence, now); err != nil {
		return err
	}
	if err := w.usage.persist(batch); err != nil {
		return err
	}
	w.usage.nextSeq++
	return nil
}

func (l *quotaLedger) seal(reports []*control.GrantReturn, epoch []byte, sequence uint64, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	nextEpoch, hasEpoch, err := validateMeterState(epoch, sequence)
	if err != nil {
		return err
	}
	nextGrants := make(map[[16]byte]quotaRecord, len(l.grants))
	for id, record := range l.grants {
		nextGrants[id] = record
	}
	for _, report := range reports {
		id := [16]byte(report.GrantId)
		record, ok := nextGrants[id]
		if !ok || record.SealedUntil > report.ValidUntilMs {
			return errInvalid
		}
		record.Remaining = min(record.Remaining, report.RemainingUnits)
		record.SealedUntil = report.ValidUntilMs
		record.UpdatedAt = now.UnixMilli()
		nextGrants[id] = record
	}
	if err := writeQuotaDocument(l.dir, nextGrants, nextEpoch, hasEpoch, sequence); err != nil {
		return err
	}
	l.grants = nextGrants
	l.epoch, l.hasEpoch, l.sequence = nextEpoch, hasEpoch, sequence
	return nil
}
