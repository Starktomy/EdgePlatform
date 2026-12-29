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
	until     int64
	sealed    bool
}

func NewQuota(units uint64) *Quota {
	return &Quota{remaining: units}
}

func (q *Quota) Remaining() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.remaining
}

func (q *Quota) Take(n int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n < 0 || uint64(n) > q.remaining || q.sealed || q.until > 0 && time.Now().UnixMilli() >= q.until {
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

// Install never increases a local balance. A later signed extension can
// supersede a return that was queued while the worker was disconnected.
func (q *Quota) Install(units uint64, until int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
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
	return q.remaining, true
}
