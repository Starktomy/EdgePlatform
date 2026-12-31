package worker

import (
	"crypto/sha256"
	"log"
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
func (w *Worker) captureUsageLocked(now time.Time) (err error) {
	if w.usage == nil {
		return nil
	}
	defer func() {
		paused := err != nil || w.usage.index.Check(maxUsageBatch) != nil
		if before := w.usage.blocked.Swap(paused); before != paused {
			log.Printf("proxy traffic paused for metering=%t, %d batches queued", paused, w.usage.index.Len())
		}
	}()
	if err = w.finishBatchesLocked(); err != nil {
		return err
	}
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
	w.usage.staged = []*control.UsageBatch{batch}
	return w.finishBatchesLocked()
}
