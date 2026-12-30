package limits

import (
	"sync"
	"time"
)

// Quota is shared by all connections drawing from one signed grant. Never
// hold this lock during network I/O. A seal fences debits and refunds while
// the worker records the balance for this exact deadline.
type Quota struct {
	mu        sync.Mutex
	remaining uint64
	ceiling   uint64
	until     int64
	sealed    bool
	inFlight  uint64
}

func NewQuota(units uint64) *Quota {
	return &Quota{remaining: units, ceiling: units}
}

func (q *Quota) Remaining() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.remaining
}

func (q *Quota) Take(n int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.takeLocked(n)
}

func (q *Quota) takeLocked(n int) bool {
	if n < 0 || q.remaining == 0 || uint64(n) > q.remaining || q.sealed || q.until > 0 && time.Now().UnixMilli() >= q.until {
		return false
	}
	q.remaining -= uint64(n)
	return true
}

func (q *Quota) Refund(n int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.sealed && n > 0 && uint64(n) <= ^uint64(0)-q.remaining {
		q.remaining += uint64(n)
	}
}

// Transfer holds a debit open until its traffic counters have been updated.
// Each reservation belongs to one I/O call. Do not copy it after creation.
type Transfer struct {
	quota    *Quota
	reserved int
}

// Reserve also supports unmetered connections with a nil quota. The lock
// protects the debit, never the rate limiter or network I/O.
func (q *Quota) Reserve(n int) (Transfer, bool) {
	if q == nil {
		return Transfer{}, true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.takeLocked(n) {
		return Transfer{}, false
	}
	q.inFlight++
	return Transfer{quota: q, reserved: n}, true
}

// Finish must follow the counter update. A seal waiting on this operation
// can then observe both the bytes transferred and the unused reservation.
func (t *Transfer) Finish(transferred int) {
	q := t.quota
	if q == nil {
		return
	}
	t.quota = nil
	q.mu.Lock()
	defer q.mu.Unlock()
	if transferred > 0 {
		q.ceiling -= min(q.ceiling, uint64(transferred))
	}
	if transferred >= 0 && transferred < t.reserved {
		q.remaining = min(q.remaining+uint64(t.reserved-transferred), q.ceiling)
	}
	q.inFlight--
}

// Install never increases a local balance. A later signed extension can
// supersede a return that was queued while the worker was disconnected.
func (q *Quota) Install(units uint64, until int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ceiling = min(q.ceiling, units)
	q.remaining = min(q.remaining, units)
	if until > q.until {
		q.sealed = false
		q.until = until
	}
}

// Seal stops further use of the expired authorization. Repeating a failed
// spool write can safely obtain the same balance until a renewal arrives.
func (q *Quota) Seal(until int64, now time.Time) (uint64, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if until <= 0 || until != q.until || now.UnixMilli() < until {
		return 0, false
	}
	q.sealed = true
	// Fence new debits immediately. Retry next tick rather than holding
	// the worker lock while a slow client finishes a write.
	if q.inFlight != 0 {
		return 0, false
	}
	return q.remaining, true
}
