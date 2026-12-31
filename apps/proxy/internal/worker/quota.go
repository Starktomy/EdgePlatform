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
	maxQuotaFileSize   = 48 << 20
	quotaProgressFile  = "quota.progress"
	maxQuotaGrantCount = 65536
)

type quotaRecord struct {
	Entitlement string `json:"entitlement"`
	Period      string `json:"period"`
	Remaining   uint64 `json:"remaining"`
	UpdatedAt   int64  `json:"updated_at"`
	SealedUntil int64  `json:"sealed_until,omitempty"`
	ValidUntil  int64  `json:"valid_until,omitempty"`
}

type quotaDocument struct {
	Version      uint32                 `json:"version"`
	LegacyUntil  int64                  `json:"legacy_until,omitempty"`
	ClosedBefore int64                  `json:"closed_before,omitempty"`
	HasProgress  bool                   `json:"has_progress,omitempty"`
	MeterEpoch   string                 `json:"meter_epoch,omitempty"`
	Sequence     uint64                 `json:"sequence"`
	Grants       map[string]quotaRecord `json:"grants"`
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
	mu           sync.Mutex
	dir          string
	epoch        [16]byte
	hasEpoch     bool
	sequence     uint64
	grants       map[[16]byte]quotaRecord
	legacyUntil  int64
	closedBefore int64
	progress     map[string]quotaDelta
	hasProgress  bool
	inherited    map[[16]byte]bool
}

func newQuotaLedger(dir string, usage *usageStore, now time.Time) (*quotaLedger, error) {
	ledger := &quotaLedger{
		dir:       dir,
		inherited: make(map[[16]byte]bool),
		grants:    make(map[[16]byte]quotaRecord),
		progress:  make(map[string]quotaDelta),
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
			document.Version != quotaFileVersion || len(document.Grants) > 2*maxQuotaGrantCount {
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
		if document.ClosedBefore < 0 || document.LegacyUntil < 0 {
			return nil, errInvalid
		}
		ledger.closedBefore, ledger.legacyUntil = document.ClosedBefore, document.LegacyUntil
		ledger.hasProgress = document.HasProgress
		ledger.sequence = document.Sequence
		legacyCount := 0
		for rawID, record := range document.Grants {
			if record.ValidUntil == 0 && record.SealedUntil == 0 {
				legacyCount++
			}
			id, ok := settingsID(rawID)
			if !ok || id == ([16]byte{}) || record.UpdatedAt <= 0 || record.SealedUntil < 0 || record.ValidUntil < 0 {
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
		if legacyCount > maxQuotaGrantCount || len(document.Grants)-legacyCount > maxQuotaGrantCount {
			return nil, errInvalid
		}
	}
	if ledger.hasProgress {
		if err := ledger.loadProgress(); err != nil {
			return nil, err
		}
	}
	if usage != nil && ledger.hasEpoch {
		if usage.index.Len() == 0 {
			// Retain the sequence even if the last batch was isolated.
			usage.epoch = append([]byte(nil), ledger.epoch[:]...)
		}
		if !bytes.Equal(usage.epoch, ledger.epoch[:]) || ledger.sequence == ^uint64(0) {
			return nil, errInvalid
		}
		usage.nextSeq = max(usage.nextSeq, ledger.sequence+1)
		if err := usage.index.Replay(ledger.sequence, func(name string) error {
			batch, err := usage.read(name)
			if err != nil {
				return err
			}
			lines := new(control.UsageLines)
			if proto.Unmarshal(batch.Payload, lines) != nil {
				return errInvalid
			}
			return ledger.persistBatch(batch, lines)
		}); err != nil {
			return nil, err
		}
	}
	return ledger, nil
}

// prepare validates the grant set, rejects conflicting grant identities, and
// returns monotonic remaining allowances without mutating live quota objects.
func (l *quotaLedger) prepare(grants []*access.Grant, restore bool) ([]quotaGrantPlan, error) {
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
		}
		if plan.until <= l.closedBefore {
			// A crash can leave the previous checkpoint in place after
			// advancing the local watermark. Keep its revision only.
			if !restore || !plan.recovered {
				return nil, errStale
			}
			plan.sealed = true
		}
		plans = append(plans, plan)
	}
	return plans, nil
}

func (w *Worker) stagedQuotaLocked(plan quotaGrantPlan) *limits.Quota {
	if current := w.quotas[plan.id]; current != nil {
		return current
	}
	limit := limits.NewQuota(plan.remaining)
	limit.PauseWhile(&w.usage.blocked)
	return limit
}

func (w *Worker) commitQuotasLocked(cfg *configuration, now time.Time) error {
	// Preserve the previous checkpoint, every grant awaiting a final sample,
	// and any retired grant that still has unspooled usage counters. Remove
	// idle references only after the checkpoint has switched and counters flush.
	pending := w.usage.pendingGrants()
	for id, q := range w.quotas {
		if w.config != nil && w.config.quotas[id] != nil || cfg.quotas[id] != nil {
			continue
		}
		if _, report := w.returns[id]; report || pending[id] {
			continue
		}
		if q.RetireIfIdle() {
			delete(w.quotas, id)
		}
	}
	w.usage.pruneCounters(w.quotas)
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
	if err := w.quotaLedger.commitPlans(cfg.quotaPlans, w.quotas, w.usage.epoch, w.usage.persistedSequence(), now); err != nil {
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

// A signed grant ends no later than the close of its UTC billing month.
// Only later authenticated grants can advance this fence. Local wall clock
// changes cannot recycle old grants or release funds on the server.
func periodFence(plans []quotaGrantPlan) int64 {
	var fence int64
	for _, p := range plans {
		if p.until <= 0 {
			return 0
		}
		until := time.UnixMilli(p.until - 1).UTC()
		start := time.Date(until.Year(), until.Month(), 1, 0, 0, 0, 0, time.UTC).UnixMilli()
		if fence == 0 || start < fence {
			fence = start
		}
	}
	return fence
}

func (l *quotaLedger) commitPlans(plans []quotaGrantPlan, live map[[16]byte]*limits.Quota, epoch []byte, sequence uint64, now time.Time) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	nextEpoch, hasEpoch, err := validateMeterState(epoch, sequence)
	if err != nil || !hasEpoch || l.hasEpoch && (l.epoch != nextEpoch || sequence < l.sequence) {
		return errInvalid
	}
	fence := max(l.closedBefore, periodFence(plans))
	// Old ledgers lack deadlines on unsealed grants. Keep them for
	// one full signed period, with a separate bounded migration budget.
	legacyUntil := l.legacyUntil
	if legacyUntil == 0 && fence > 0 {
		legacyUntil = time.UnixMilli(fence).UTC().AddDate(0, 1, 0).UnixMilli()
	}
	nextGrants := make(map[[16]byte]quotaRecord, len(l.grants))
	for id, record := range l.grants {
		deadline := max(record.ValidUntil, record.SealedUntil)
		if deadline == 0 {
			deadline = legacyUntil
		}
		if live[id] == nil && deadline > 0 && deadline <= fence {
			continue
		}
		nextGrants[id] = record
	}
	for _, plan := range plans {
		previous, known := l.grants[plan.id]
		remaining := plan.remaining
		if known {
			remaining = min(remaining, previous.Remaining)
		}
		nextGrants[plan.id] = quotaRecord{
			Entitlement: hex.EncodeToString(plan.entitlement[:]),
			Period:      hex.EncodeToString(plan.period[:]),
			Remaining:   remaining, UpdatedAt: now.UnixMilli(),
			SealedUntil: previous.SealedUntil, ValidUntil: max(previous.ValidUntil, plan.until),
		}
	}
	legacyCount := 0
	for _, g := range nextGrants {
		if g.ValidUntil == 0 && g.SealedUntil == 0 {
			legacyCount++
		}
	}
	if legacyCount > maxQuotaGrantCount || len(nextGrants)-legacyCount > maxQuotaGrantCount {
		return errInvalid
	}
	if !l.hasProgress {
		if err := writeQuotaFile(l.dir, quotaProgressFile, []byte("{}")); err != nil {
			return err
		}
	}
	if err := writeQuotaDocument(l.dir, nextGrants, nextEpoch, hasEpoch, sequence, fence, legacyUntil); err != nil {
		return err
	}
	l.grants, l.closedBefore, l.legacyUntil = nextGrants, fence, legacyUntil
	l.epoch, l.hasEpoch, l.sequence = nextEpoch, hasEpoch, sequence
	l.progress = make(map[string]quotaDelta)
	l.hasProgress = true
	for id := range l.inherited {
		if _, ok := l.grants[id]; !ok {
			delete(l.inherited, id)
		}
	}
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

func writeQuotaDocument(dir string, grants map[[16]byte]quotaRecord, epoch [16]byte, hasEpoch bool, sequence uint64, fence, legacyUntil int64) error {
	document := quotaDocument{Version: quotaFileVersion, ClosedBefore: fence, LegacyUntil: legacyUntil, HasProgress: true, Sequence: sequence, Grants: make(map[string]quotaRecord, len(grants))}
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
	return writeQuotaFile(dir, quotaFile, raw)
}

func writeQuotaFile(dir, filename string, raw []byte) error {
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
	if err = os.Rename(name, dir+string(os.PathSeparator)+filename); err != nil {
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
