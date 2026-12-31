package worker

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"

	"edge.local/platform/apps/proxy/internal/limits"
	control "edge.local/platform/contracts/gen/control/v1"
)

// High frequency checkpoints contain only balances changed since the last
// policy commit. Their sequence makes a crash while folding them idempotent.
type quotaDelta struct {
	Remaining   uint64 `json:"remaining"`
	SealedUntil int64  `json:"sealed_until,omitempty"`
}

type quotaProgress struct {
	Epoch    string                `json:"epoch"`
	Sequence uint64                `json:"sequence"`
	Balances map[string]quotaDelta `json:"balances"`
}

func (l *quotaLedger) loadProgress() error {
	raw, err := readPrivateLimit(l.dir, quotaProgressFile, maxQuotaFileSize)
	if err != nil {
		return err
	}
	var p quotaProgress
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(&struct{}{}) != io.EOF || len(p.Balances) > 2*maxQuotaGrantCount {
		return errInvalid
	}
	if p.Sequence <= l.sequence {
		return nil
	}
	if p.Epoch != hex.EncodeToString(l.epoch[:]) || len(p.Balances) == 0 {
		return errInvalid
	}
	for key, b := range p.Balances {
		id, valid := settingsID(key)
		r, ok := l.grants[id]
		if !valid || !ok || b.Remaining > r.Remaining || b.SealedUntil < r.SealedUntil {
			return errInvalid
		}
		r.Remaining, r.SealedUntil = b.Remaining, b.SealedUntil
		l.grants[id] = r
	}
	l.progress, l.sequence = p.Balances, p.Sequence
	return nil
}

func (l *quotaLedger) persistBatch(b *control.UsageBatch, lines *control.UsageLines) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.hasEpoch || !bytes16Equal(l.epoch[:], b.MeterEpoch) || b.Sequence != l.sequence+1 {
		return errInvalid
	}
	// Debit completed byte counts only. A quota object's live remaining
	// balance may also include reservations still waiting on a socket.
	changed := make(map[[16]byte]quotaRecord)
	for _, line := range lines.Lines {
		if len(line.QuotaGrantId) != 16 || line.Quantity == 0 {
			return errInvalid
		}
		id := [16]byte(line.QuotaGrantId)
		record, ok := changed[id]
		if !ok {
			record, ok = l.grants[id]
		}
		if !ok || record.Entitlement != hex.EncodeToString(line.EntitlementId) || record.Period != hex.EncodeToString(line.PeriodId) {
			return errInvalid
		}
		record.Remaining -= min(record.Remaining, line.Quantity)
		changed[id] = record
	}
	for _, report := range lines.GrantReturns {
		if len(report.GrantId) != 16 {
			return errInvalid
		}
		id := [16]byte(report.GrantId)
		record, ok := l.grants[id]
		if !ok || record.SealedUntil > report.ValidUntilMs || record.Entitlement != hex.EncodeToString(report.EntitlementId) || record.Period != hex.EncodeToString(report.PeriodId) {
			return errInvalid
		}
		record.Remaining = min(record.Remaining, report.RemainingUnits)
		record.SealedUntil = report.ValidUntilMs
		changed[id] = record
	}
	if len(changed) == 0 {
		return errInvalid
	}
	progress := maps.Clone(l.progress)
	for id, r := range changed {
		progress[hex.EncodeToString(id[:])] = quotaDelta{r.Remaining, r.SealedUntil}
	}
	raw, err := json.Marshal(quotaProgress{hex.EncodeToString(l.epoch[:]), b.Sequence, progress})
	if err != nil || len(raw) > maxQuotaFileSize {
		return errInvalid
	}
	if err = writeQuotaFile(l.dir, quotaProgressFile, raw); err != nil {
		return err
	}
	for id, r := range changed {
		r.UpdatedAt = b.ToUnixMs
		l.grants[id] = r
	}
	l.sequence, l.progress = b.Sequence, progress
	return nil
}

func (u *usageStore) pruneCounters(live map[[16]byte]*limits.Quota) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for key, c := range u.counters {
		if live[key.grant] == nil && c.upload.Load() == 0 && c.download.Load() == 0 {
			delete(u.counters, key)
		}
	}
}
