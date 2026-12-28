package worker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	"edge.local/platform/apps/proxy/internal/singbox"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

const (
	usageDirectory = "usage"
	maxUsageBatch  = 4 << 20
)

type usageKey struct {
	principal   [16]byte
	credential  [16]byte
	entitlement [16]byte
	grant       [16]byte
	generation  uint64
}

var errQuotaExceeded = errors.New("proxy quota exceeded")

type quotaLimit struct {
	remaining atomic.Uint64
}

func newQuotaLimit(units uint64) *quotaLimit {
	limit := &quotaLimit{}
	limit.remaining.Store(units)
	return limit
}

func (q *quotaLimit) take(n int) bool {
	if n < 0 {
		return false
	}
	amount := uint64(n)
	for {
		remaining := q.remaining.Load()
		if amount > remaining {
			return false
		}
		if q.remaining.CompareAndSwap(remaining, remaining-amount) {
			return true
		}
	}
}

func (q *quotaLimit) refund(n int) {
	if n > 0 {
		q.remaining.Add(uint64(n))
	}
}

func (q *quotaLimit) constrain(units uint64) {
	for {
		remaining := q.remaining.Load()
		if remaining <= units || q.remaining.CompareAndSwap(remaining, units) {
			return
		}
	}
}

type usageCounter struct {
	upload   atomic.Uint64
	download atomic.Uint64
}

func (c *usageCounter) addUpload(n int) {
	if n > 0 {
		c.upload.Add(uint64(n))
	}
}

func (c *usageCounter) addDownload(n int) {
	if n > 0 {
		c.download.Add(uint64(n))
	}
}

type usageStore struct {
	dir         string
	mu          sync.Mutex
	counters    map[usageKey]*usageCounter
	epoch       []byte
	nextSeq     uint64
	windowStart time.Time
}

func newUsageStore(stateDir string, now time.Time) (*usageStore, error) {
	dir := filepath.Join(stateDir, usageDirectory)
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	store := &usageStore{dir: dir, counters: make(map[usageKey]*usageCounter), windowStart: now}
	pending, err := store.pending()
	if err != nil {
		return nil, err
	}
	if len(pending) > 0 {
		store.epoch = append([]byte(nil), pending[0].MeterEpoch...)
		for _, batch := range pending {
			if !bytes16Equal(batch.MeterEpoch, store.epoch) {
				return nil, errInvalid
			}
			if batch.Sequence >= store.nextSeq {
				store.nextSeq = batch.Sequence + 1
			}
		}
	} else {
		store.epoch = randomBytes(16)
		store.nextSeq = 1
	}
	return store, nil
}

func (u *usageStore) counter(key usageKey) *usageCounter {
	u.mu.Lock()
	defer u.mu.Unlock()
	if value := u.counters[key]; value != nil {
		return value
	}
	value := &usageCounter{}
	u.counters[key] = value
	return value
}

func (u *usageStore) persistedSequence() uint64 {
	if u == nil || u.nextSeq <= 1 {
		return 0
	}
	return u.nextSeq - 1
}

func (u *usageStore) restoreForward(values map[usageKey][2]uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for key, value := range values {
		counter := u.counters[key]
		if counter == nil {
			counter = &usageCounter{}
			u.counters[key] = counter
		}
		if value[0] != 0 {
			counter.upload.Add(value[0])
		}
		if value[1] != 0 {
			counter.download.Add(value[1])
		}
	}
}

func (u *usageStore) takeForward() map[usageKey][2]uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[usageKey][2]uint64, len(u.counters))
	for key, counter := range u.counters {
		value := [2]uint64{counter.upload.Swap(0), counter.download.Swap(0)}
		if value[0] != 0 || value[1] != 0 {
			out[key] = value
		}
	}
	return out
}

func (u *usageStore) persist(batch *control.UsageBatch) error {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	if err != nil || len(raw) == 0 || len(raw) > maxUsageBatch || len(batch.BatchId) != 16 {
		return errInvalid
	}
	root, err := os.OpenRoot(u.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp, err := root.OpenFile(".tmp-"+hex.EncodeToString(batch.BatchId), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	name := hex.EncodeToString(batch.BatchId) + ".batch"
	failed := true
	defer func() {
		if failed {
			_ = root.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(raw); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = root.Rename(filepath.Base(tmp.Name()), name); err != nil {
		return err
	}
	dirFile, err := root.Open(".")
	if err != nil {
		return err
	}
	err = dirFile.Sync()
	_ = dirFile.Close()
	if err == nil {
		failed = false
	}
	return err
}

func (u *usageStore) pending() ([]*control.UsageBatch, error) {
	root, err := os.OpenRoot(u.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	entries, err := directory.ReadDir(-1)
	_ = directory.Close()
	if err != nil {
		return nil, err
	}
	batches := make([]*control.UsageBatch, 0)
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != 32+len(".batch") || filepath.Ext(name) != ".batch" || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil || !private(info) || info.Size() <= 0 || info.Size() > maxUsageBatch {
			return nil, errInvalid
		}
		raw, err := readFrom(root, name)
		if err != nil {
			return nil, err
		}
		batch := new(control.UsageBatch)
		if proto.Unmarshal(raw, batch) != nil || hex.EncodeToString(batch.BatchId) != name[:32] || !validStoredBatch(batch) {
			return nil, errInvalid
		}
		batches = append(batches, batch)
	}
	sort.Slice(batches, func(i, j int) bool { return batches[i].Sequence < batches[j].Sequence })
	return batches, nil
}

func (u *usageStore) acknowledge(batchID []byte, disposition control.Disposition) error {
	name := hex.EncodeToString(batchID) + ".batch"
	switch disposition {
	case control.Disposition_STORED, control.Disposition_DUPLICATE:
		err := os.Remove(filepath.Join(u.dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	case control.Disposition_QUARANTINE:
		dir := filepath.Join(u.dir, "quarantine")
		if err := ensurePrivateDir(dir); err != nil {
			return err
		}
		return os.Rename(filepath.Join(u.dir, name), filepath.Join(dir, name))
	default:
		return errUsageRetry
	}
}

var errUsageRetry = errors.New("usage retry required")

func validStoredBatch(batch *control.UsageBatch) bool {
	if batch == nil || len(batch.BatchId) != 16 || len(batch.AssignmentId) != 16 ||
		len(batch.MeterEpoch) != 16 || batch.Sequence == 0 || batch.PolicyRevision == 0 ||
		batch.FromUnixMs <= 0 || batch.ToUnixMs <= batch.FromUnixMs ||
		len(batch.Payload) == 0 || len(batch.Payload) > maxUsageBatch || len(batch.PayloadSha256) != sha256.Size {
		return false
	}
	sum := sha256.Sum256(batch.Payload)
	return string(sum[:]) == string(batch.PayloadSha256)
}

func bytes16Equal(left, right []byte) bool {
	return len(left) == 16 && len(right) == 16 && string(left) == string(right)
}

func usageKeyForAccount(account *account) usageKey {
	return usageKey{
		principal: account.principalBytes, credential: copy16(account.credential),
		entitlement: account.entitlement, grant: account.grant, generation: account.generation,
	}
}

func copy16(raw []byte) (out [16]byte) {
	copy(out[:], raw)
	return
}

func randomBytes(n int) []byte {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return raw
}

// captureUsageLocked snapshots counters for the active assignment. The caller
// holds Worker.mu so the target and sing-box runtime cannot change beneath it.
func (w *Worker) captureUsageLocked(now time.Time) error {
	if w.usage == nil || w.result == nil {
		return nil
	}
	target := w.result.GetActive().GetTarget()
	if target == nil || target.GetModule() != control.Module_PROXY || len(target.GetAssignmentId()) != 16 {
		return nil
	}
	forwardValues := w.usage.takeForward()
	values := make(map[usageKey][2]uint64, len(forwardValues))
	for key, value := range forwardValues {
		values[key] = value
	}
	var singboxValues []singbox.UsageRecord
	if w.singbox != nil {
		singboxValues = w.singbox.TakeUsage()
		for _, record := range singboxValues {
			key := usageKey{
				principal: record.Principal, credential: record.Credential,
				entitlement: record.Entitlement, grant: record.Grant, generation: record.Generation,
			}
			value := values[key]
			value[0] += record.Upload
			value[1] += record.Download
			values[key] = value
		}
	}
	if len(values) == 0 {
		return nil
	}
	to := now.UTC()
	from := w.usage.windowStart.UTC()
	if !to.After(from) {
		to = from.Add(time.Millisecond)
	}
	keys := make([]usageKey, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		return string(keys[i].principal[:])+string(keys[i].credential[:])+string(keys[i].entitlement[:]) <
			string(keys[j].principal[:])+string(keys[j].credential[:])+string(keys[j].entitlement[:])
	})
	lines := make([]*control.UsageLine, 0, len(keys))
	for _, key := range keys {
		value := values[key]
		quantity := value[0] + value[1]
		if quantity == 0 {
			continue
		}
		lines = append(lines, &control.UsageLine{
			PrincipalId: key.principal[:], CredentialId: key.credential[:],
			CredentialGeneration: key.generation, EntitlementId: key.entitlement[:],
			QuotaGrantId: key.grant[:], ResourceId: target.GetAssignmentId(), Metric: "proxy_transfer",
			UploadBytes: value[0], DownloadBytes: value[1], Quantity: quantity,
		})
	}
	if len(lines) == 0 {
		return nil
	}
	payload, err := proto.Marshal(&control.UsageLines{Lines: lines})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	revision := w.result.GetActive().GetRevision()
	if revision == 0 {
		revision = 1
	}
	batch := &control.UsageBatch{
		BatchId: randomBytes(16), AssignmentId: target.GetAssignmentId(),
		MeterEpoch: w.usage.epoch, Sequence: w.usage.nextSeq,
		FromUnixMs: from.UnixMilli(), ToUnixMs: to.UnixMilli(), Payload: payload,
		PayloadSha256: sum[:], PolicyRevision: revision,
	}
	if w.quotaLedger != nil {
		if err = w.quotaLedger.persistProgress(w.currentQuotaLimitsLocked(), w.usage.epoch, batch.Sequence, to); err != nil {
			w.usage.restoreForward(forwardValues)
			if w.singbox != nil {
				w.singbox.RestoreUsage(singboxValues)
			}
			return err
		}
	}
	if err = w.usage.persist(batch); err != nil {
		w.usage.restoreForward(forwardValues)
		if w.singbox != nil {
			w.singbox.RestoreUsage(singboxValues)
		}
		return err
	}
	w.usage.nextSeq++
	w.usage.windowStart = to
	return nil
}

func (w *Worker) flushUsage(ctx context.Context) error {
	pending, err := w.usage.pending()
	if err != nil || len(pending) == 0 {
		return err
	}
	socket := filepath.Join(w.dir, "ingest.sock")
	info, err := os.Lstat(socket)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 || !private(info) {
		return errInvalid
	}
	conn, err := grpc.NewClient("passthrough:///edge-agent-ingest",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return dialAgentIngest(ctx, socket)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDisableRetry(),
		grpc.WithDisableServiceConfig(), grpc.WithNoProxy())
	if err != nil {
		return err
	}
	defer conn.Close()
	client := local.NewAgentIngestClient(conn)
	for _, batch := range pending {
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		ack, submitErr := client.SubmitUsage(call, batch,
			grpc.MaxCallSendMsgSize(8<<20), grpc.MaxCallRecvMsgSize(1<<20))
		cancel()
		if submitErr != nil {
			return submitErr
		}
		if err = w.usage.acknowledge(batch.BatchId, ack.GetDisposition()); err != nil {
			return err
		}
	}
	return nil
}

func dialAgentIngest(ctx context.Context, path string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	raw, err := conn.(*net.UnixConn).SyscallConn()
	var peer *syscall.Ucred
	var sockErr error
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			peer, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		})
	}
	if err != nil || sockErr != nil || peer == nil || int(peer.Uid) != os.Geteuid() {
		_ = conn.Close()
		return nil, errInvalid
	}
	return conn, nil
}

func (w *Worker) usageLoop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		w.mu.Lock()
		_ = w.captureUsageLocked(time.Now())
		w.mu.Unlock()
		if err := w.flushUsage(ctx); err != nil && ctx.Err() == nil {
			// Do not log payloads or remote errors. The durable batch stays queued.
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type countingWriter struct {
	writer  io.Writer
	counter *usageCounter
	quota   *quotaLimit
	limiter *limits.RateLimiter
	ctx     context.Context
	upload  bool
}

func (w countingWriter) Write(p []byte) (int, error) {
	if w.quota != nil && !w.quota.take(len(p)) {
		return 0, errQuotaExceeded
	}
	var n int
	var err error
	if w.limiter != nil {
		n, err = w.limiter.Write(w.ctx, w.writer, p)
	} else {
		n, err = w.writer.Write(p)
	}
	if w.quota != nil && n < len(p) {
		w.quota.refund(len(p) - n)
	}
	if w.counter != nil {
		if w.upload {
			w.counter.addUpload(n)
		} else {
			w.counter.addDownload(n)
		}
	}
	return n, err
}
