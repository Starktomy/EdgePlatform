package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	access "edge.local/platform/contracts/gen/access/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

const (
	quotaFile          = "quota.json"
	quotaFileVersion   = 1
	maxQuotaFileSize   = 16 << 20
	maxQuotaGrantCount = 65536
)

type quotaRecord struct {
	Entitlement string `json:"entitlement"`
	Period      string `json:"period"`
	Remaining   uint64 `json:"remaining"`
	UpdatedAt   int64  `json:"updated_at"`
	SealedUntil int64  `json:"sealed_until,omitempty"`
}

type quotaDocument struct {
	Version    uint32                 `json:"version"`
	MeterEpoch string                 `json:"meter_epoch,omitempty"`
	Sequence   uint64                 `json:"sequence"`
	Grants     map[string]quotaRecord `json:"grants"`
}

type quotaGrantPlan struct {
	id          [16]byte
	entitlement [16]byte
	period      [16]byte
	remaining   uint64
	until       int64
	recovered   bool
	sealed      bool
}

// quotaLedger persists the locally observed remaining allowance for each grant.
// The server-provided ReservedUnits is itself a remaining value, so the worker
// always retains the lower of the two. That monotonic rule prevents a stale
// snapshot from replenishing quota after restart, reload, or another node has
// already consumed part of the same grant.
type quotaLedger struct {
	mu                sync.Mutex
	dir               string
	epoch             [16]byte
	hasEpoch          bool
	sequence          uint64
	grants            map[[16]byte]quotaRecord
	pendingDeductions map[[16]byte]uint64
	inherited         map[[16]byte]bool
}

func newQuotaLedger(dir string, usage *usageStore, now time.Time) (*quotaLedger, error) {
	ledger := &quotaLedger{
		dir:               dir,
		inherited:         make(map[[16]byte]bool),
		grants:            make(map[[16]byte]quotaRecord),
		pendingDeductions: make(map[[16]byte]uint64),
	}
	raw, err := readPrivateLimit(dir, quotaFile, maxQuotaFileSize)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		if len(raw) == 0 || len(raw) > maxQuotaFileSize {
			return nil, errInvalid
		}
		var document quotaDocument
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&document); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
			document.Version != quotaFileVersion || len(document.Grants) > maxQuotaGrantCount {
			return nil, errInvalid
		}
		if document.MeterEpoch != "" {
			epoch, ok := settingsID(document.MeterEpoch)
			if !ok {
				return nil, errInvalid
			}
			ledger.epoch, ledger.hasEpoch = epoch, true
		} else if document.Sequence != 0 {
			return nil, errInvalid
		}
		ledger.sequence = document.Sequence
		for rawID, record := range document.Grants {
			id, ok := settingsID(rawID)
			if !ok || id == ([16]byte{}) || record.UpdatedAt <= 0 || record.SealedUntil < 0 {
				return nil, errInvalid
			}
			entitlement, ok := settingsID(record.Entitlement)
			if !ok || entitlement == ([16]byte{}) {
				return nil, errInvalid
			}
			period, ok := settingsID(record.Period)
			if !ok || period == ([16]byte{}) {
				return nil, errInvalid
			}
			ledger.grants[id] = record
			ledger.inherited[id] = true
		}
	}
	if usage != nil {
		pending, err := usage.pending()
		if err != nil {
			return nil, err
		}
		for _, batch := range pending {
			if ledger.hasEpoch && bytes.Equal(batch.MeterEpoch, ledger.epoch[:]) && batch.Sequence <= ledger.sequence {
				continue
			}
			lines := new(control.UsageLines)
			if proto.Unmarshal(batch.Payload, lines) != nil {
				return nil, errInvalid
			}
			for _, line := range lines.Lines {
				if line == nil || len(line.QuotaGrantId) != 16 || line.Quantity == 0 {
					continue
				}
				var id [16]byte
				copy(id[:], line.QuotaGrantId)
				if record, ok := ledger.grants[id]; ok {
					if line.Quantity >= record.Remaining {
						record.Remaining = 0
					} else {
						record.Remaining -= line.Quantity
					}
					record.UpdatedAt = now.UnixMilli()
					ledger.grants[id] = record
				} else if line.Quantity > ^uint64(0)-ledger.pendingDeductions[id] {
					return nil, errInvalid
				} else {
					ledger.pendingDeductions[id] += line.Quantity
				}
			}
		}
	}
	return ledger, nil
}

// prepare validates the grant set, rejects conflicting grant identities, and
// returns monotonic remaining allowances without mutating live quota objects.
func (l *quotaLedger) prepare(grants []*access.Grant) ([]quotaGrantPlan, error) {
	seenID := make(map[[16]byte]bool, len(grants))
	seenScope := make(map[string]bool, len(grants))
	l.mu.Lock()
	defer l.mu.Unlock()
	plans := make([]quotaGrantPlan, 0, len(grants))
	for _, grant := range grants {
		if grant == nil || len(grant.Id) != 16 || len(grant.EntitlementId) != 16 || len(grant.PeriodId) != 16 {
			return nil, errInvalid
		}
		var plan quotaGrantPlan
		copy(plan.id[:], grant.Id)
		copy(plan.entitlement[:], grant.EntitlementId)
		copy(plan.period[:], grant.PeriodId)
		if plan.id == ([16]byte{}) || plan.entitlement == ([16]byte{}) || plan.period == ([16]byte{}) || seenID[plan.id] {
			return nil, errInvalid
		}
		scope := string(grant.EntitlementId) + string(grant.PrincipalId)
		if seenScope[scope] {
			return nil, errInvalid
		}
		seenID[plan.id], seenScope[scope] = true, true
		plan.remaining, plan.until = grant.ReservedUnits, grant.ValidUntilMs
		if record, ok := l.grants[plan.id]; ok {
			plan.recovered, plan.sealed = l.inherited[plan.id], record.SealedUntil >= plan.until
			entitlement, valid := settingsID(record.Entitlement)
			if !valid || entitlement != plan.entitlement {
				return nil, errStale
			}
			period, valid := settingsID(record.Period)
			if !valid || period != plan.period {
				return nil, errStale
			}
			if record.Remaining < plan.remaining {
				plan.remaining = record.Remaining
			}
		} else if deduction := l.pendingDeductions[plan.id]; deduction >= plan.remaining {
			plan.remaining = 0
		} else {
			plan.remaining -= deduction
		}
		if _, pending := l.pendingDeductions[plan.id]; pending {
			plan.recovered = true
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

func (w *Worker) currentQuotaLimitsLocked() map[[16]byte]uint64 {
	out := make(map[[16]byte]uint64, len(w.quotas))
	for id, limit := range w.quotas {
		out[id] = limit.Remaining()
	}
	return out
}

func (w *Worker) clampQuotaPlansLocked(plans []quotaGrantPlan) []quotaGrantPlan {
	live := w.currentQuotaLimitsLocked()
	for i := range plans {
		if remaining, ok := live[plans[i].id]; ok && remaining < plans[i].remaining {
			plans[i].remaining = remaining
		}
	}
	return plans
}

func (w *Worker) stagedQuotaLocked(plan quotaGrantPlan) *limits.Quota {
	if current := w.quotas[plan.id]; current != nil {
		return current
	}
	return limits.NewQuota(plan.remaining)
}

func (w *Worker) commitQuotasLocked(cfg *configuration, now time.Time) error {
	for _, plan := range cfg.quotaPlans {
		limit := cfg.quotas[plan.id]
		if limit == nil {
			return errInvalid
		}
		limit.Install(plan.remaining, plan.until)
		if plan.sealed {
			limit.Seal(plan.until, time.UnixMilli(plan.until))
		}
		w.quotas[plan.id] = limit
	}
	if err := w.quotaLedger.commitPlans(cfg.quotaPlans, w.currentQuotaLimitsLocked(), w.usage.epoch, w.usage.persistedSequence(), now); err != nil {
		return err
	}
	w.trackReturnsLocked(cfg.quotaPlans)
	return nil
}

func (l *quotaLedger) periodFor(id [16]byte) (string, bool) {
	if l == nil {
		return "", false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.grants[id]
	return rec.Period, ok
}

func (l *quotaLedger) commitPlans(plans []quotaGrantPlan, limits map[[16]byte]uint64, epoch []byte, sequence uint64, now time.Time) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	nextGrants := make(map[[16]byte]quotaRecord, len(l.grants)+len(plans))
	activeSet := make(map[[16]byte]bool, len(plans))
	for _, plan := range plans {
		activeSet[plan.id] = true
	}
	for id, record := range l.grants {
		if len(l.grants)+len(plans) >= maxQuotaGrantCount-1024 &&
			!activeSet[id] && record.SealedUntil > 0 && record.SealedUntil < now.UnixMilli() && record.Remaining == 0 {
			continue
		}
		nextGrants[id] = record
	}
	nextPending := make(map[[16]byte]uint64, len(l.pendingDeductions))
	for id, amount := range l.pendingDeductions {
		nextPending[id] = amount
	}
	for _, plan := range plans {
		remaining := plan.remaining
		if current, ok := limits[plan.id]; ok && current < remaining {
			remaining = current
		}
		if record, ok := nextGrants[plan.id]; ok && record.Remaining < remaining {
			remaining = record.Remaining
		}
		nextGrants[plan.id] = quotaRecord{
			Entitlement: hex.EncodeToString(plan.entitlement[:]),
			Period:      hex.EncodeToString(plan.period[:]),
			Remaining:   remaining,
			UpdatedAt:   now.UnixMilli(),
			SealedUntil: nextGrants[plan.id].SealedUntil,
		}
		if plan.recovered {
			l.inherited[plan.id] = true
		}
		delete(nextPending, plan.id)
	}
	if len(nextGrants) > maxQuotaGrantCount {
		return errInvalid
	}
	nextEpoch, hasEpoch, err := validateMeterState(epoch, sequence)
	if err != nil {
		return err
	}
	if err := writeQuotaDocument(l.dir, nextGrants, nextEpoch, hasEpoch, sequence); err != nil {
		return err
	}
	l.grants, l.pendingDeductions = nextGrants, nextPending
	l.epoch, l.hasEpoch, l.sequence = nextEpoch, hasEpoch, sequence
	return nil
}

func (l *quotaLedger) persistProgress(limits map[[16]byte]uint64, epoch []byte, sequence uint64, now time.Time) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	nextGrants := make(map[[16]byte]quotaRecord, len(l.grants))
	for id, record := range l.grants {
		if current, ok := limits[id]; ok {
			if current < record.Remaining {
				record.Remaining = current
				record.UpdatedAt = now.UnixMilli()
			}
		}
		nextGrants[id] = record
	}
	nextEpoch, hasEpoch, err := validateMeterState(epoch, sequence)
	if err != nil {
		return err
	}
	if err := writeQuotaDocument(l.dir, nextGrants, nextEpoch, hasEpoch, sequence); err != nil {
		return err
	}
	l.grants = nextGrants
	l.epoch, l.hasEpoch, l.sequence = nextEpoch, hasEpoch, sequence
	return nil
}

func validateMeterState(epoch []byte, sequence uint64) ([16]byte, bool, error) {
	var out [16]byte
	if len(epoch) == 0 {
		if sequence != 0 {
			return out, false, errInvalid
		}
		return out, false, nil
	}
	if len(epoch) != 16 {
		return out, false, errInvalid
	}
	copy(out[:], epoch)
	return out, true, nil
}

func writeQuotaDocument(dir string, grants map[[16]byte]quotaRecord, epoch [16]byte, hasEpoch bool, sequence uint64) error {
	document := quotaDocument{Version: quotaFileVersion, Sequence: sequence, Grants: make(map[string]quotaRecord, len(grants))}
	if hasEpoch {
		document.MeterEpoch = hex.EncodeToString(epoch[:])
	}
	for id, record := range grants {
		document.Grants[hex.EncodeToString(id[:])] = record
	}
	raw, err := json.Marshal(document)
	if err != nil || len(raw) == 0 || len(raw) > maxQuotaFileSize {
		return errInvalid
	}
	file, err := os.CreateTemp(dir, ".quota-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name)
	failed := true
	defer func() {
		if failed {
			_ = file.Close()
		}
	}()
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(name, dir+string(os.PathSeparator)+quotaFile); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = directory.Sync()
	_ = directory.Close()
	if err == nil {
		failed = false
	}
	return err
}
