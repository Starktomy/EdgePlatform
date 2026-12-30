package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	usageDirName       = "usage"
	usageQuarantine    = "quarantine"
	maxUsageBatchBytes = 4 << 20
	maxPendingUsage    = 4096
	maxQuarantineUsage = 256
)

type usageQueue struct {
	mu  sync.Mutex
	dir string
}

func newUsageQueue(stateDir string) (*usageQueue, error) {
	q := &usageQueue{dir: filepath.Join(stateDir, usageDirName)}
	if err := prepareUsageDir(q.dir); err != nil {
		return nil, err
	}
	if err := prepareUsageDir(filepath.Join(q.dir, usageQuarantine)); err != nil {
		return nil, err
	}
	return q, nil
}

func prepareUsageDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errWorkerPath
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errWorkerPath
	}
	return nil
}

func (q *usageQueue) store(batch *control.UsageBatch) (control.Disposition, error) {
	if !validUsageBatch(batch) {
		return control.Disposition_QUARANTINE, nil
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	if err != nil || len(raw) > maxUsageBatchBytes {
		return control.Disposition_QUARANTINE, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	name := hex.EncodeToString(batch.BatchId) + ".batch"
	path := filepath.Join(q.dir, name)
	if _, err = os.Lstat(path); err == nil {
		prior, readErr := readUsageFile(path)
		if readErr != nil {
			return control.Disposition_QUARANTINE, nil
		}
		if bytes.Equal(prior, raw) {
			return control.Disposition_DUPLICATE, nil
		}
		return control.Disposition_QUARANTINE, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return control.Disposition_RETRY, err
	}
	if entries, listErr := os.ReadDir(q.dir); listErr == nil {
		pendingCount := 0
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == ".batch" {
				pendingCount++
			}
		}
		if pendingCount >= maxPendingUsage {
			return control.Disposition_RETRY, errWorkerPath
		}
	}
	dir, err := os.Open(q.dir)
	if err != nil {
		return control.Disposition_RETRY, err
	}
	err = atomicWrite(dir, name, raw)
	_ = dir.Close()
	if err != nil {
		return control.Disposition_RETRY, err
	}
	return control.Disposition_STORED, nil
}

func readUsageFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || info.Size() <= 0 || info.Size() > maxUsageBatchBytes {
		return nil, errWorkerPath
	}
	return os.ReadFile(path)
}

func (q *usageQueue) pendingFiles() ([]string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == usageQuarantine || len(entry.Name()) != 32+len(".batch") || filepath.Ext(entry.Name()) != ".batch" {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (q *usageQueue) readBatchFile(name string) (*control.UsageBatch, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	path := filepath.Join(q.dir, name)
	raw, err := readUsageFile(path)
	if err != nil {
		q.quarantineName(name)
		return nil, false
	}
	batch := new(control.UsageBatch)
	if proto.Unmarshal(raw, batch) != nil || hex.EncodeToString(batch.BatchId) != name[:32] || !validUsageBatch(batch) {
		q.quarantineName(name)
		return nil, false
	}
	return batch, true
}

func (q *usageQueue) pending() ([]*control.UsageBatch, error) {
	names, err := q.pendingFiles()
	if err != nil {
		return nil, err
	}
	batches := make([]*control.UsageBatch, 0, len(names))
	for _, name := range names {
		if batch, ok := q.readBatchFile(name); ok {
			batches = append(batches, batch)
		}
	}
	sort.Slice(batches, func(i, j int) bool {
		if batches[i].Sequence != batches[j].Sequence {
			return batches[i].Sequence < batches[j].Sequence
		}
		return bytes.Compare(batches[i].BatchId, batches[j].BatchId) < 0
	})
	return batches, nil
}

func (q *usageQueue) quarantineName(name string) {
	qDir := filepath.Join(q.dir, usageQuarantine)
	if entries, err := os.ReadDir(qDir); err == nil && len(entries) >= maxQuarantineUsage {
		for _, e := range entries[:len(entries)-maxQuarantineUsage+1] {
			_ = os.Remove(filepath.Join(qDir, e.Name()))
		}
	}
	_ = os.Rename(filepath.Join(q.dir, name), filepath.Join(qDir, name))
}

func (q *usageQueue) complete(batch *control.UsageBatch, disposition control.Disposition) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	name := hex.EncodeToString(batch.BatchId) + ".batch"
	source := filepath.Join(q.dir, name)
	switch disposition {
	case control.Disposition_STORED, control.Disposition_DUPLICATE:
		err := os.Remove(source)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	case control.Disposition_QUARANTINE, control.Disposition_SUPERSEDED:
		q.quarantineName(name)
		return nil
	default:
		return errDisconnected
	}
}

func nonZeroID(b []byte) bool {
	if len(b) != 16 {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

func validUsageBatch(batch *control.UsageBatch) bool {
	if batch == nil || !nonZeroID(batch.BatchId) || !nonZeroID(batch.AssignmentId) ||
		!nonZeroID(batch.MeterEpoch) || batch.Sequence == 0 || batch.PolicyRevision == 0 ||
		batch.FromUnixMs <= 0 || batch.ToUnixMs <= batch.FromUnixMs ||
		len(batch.Payload) == 0 || len(batch.Payload) > maxUsageBatchBytes ||
		len(batch.PayloadSha256) != sha256.Size || len(batch.ProtoReflect().GetUnknown()) > 0 {
		return false
	}
	sum := sha256.Sum256(batch.Payload)
	return bytes.Equal(sum[:], batch.PayloadSha256)
}

type usageIngestServer struct {
	local.UnimplementedAgentIngestServer
	queue  *usageQueue
	access *accessQueue
	lease  *leaseBroker
}

func (s *usageIngestServer) SubmitUsage(ctx context.Context, batch *control.UsageBatch) (*control.UsageAck, error) {
	_ = ctx
	disposition, err := s.queue.store(batch)
	if err != nil {
		return nil, err
	}
	return &control.UsageAck{BatchId: append([]byte(nil), batch.GetBatchId()...), Disposition: disposition}, nil
}

func (s *usageIngestServer) AcquireConnectionLease(ctx context.Context, request *local.LeaseAcquireRequest) (*control.ConnectionLease, error) {
	if s.lease == nil {
		return nil, errDisconnected
	}
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.lease.acquire(call, request)
}

func (s *usageIngestServer) RenewConnectionLease(ctx context.Context, request *local.LeaseRenewRequest) (*control.ConnectionLease, error) {
	if s.lease == nil {
		return nil, errDisconnected
	}
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.lease.renew(call, request)
}

func (s *usageIngestServer) ReleaseConnectionLease(ctx context.Context, request *local.LeaseReleaseRequest) (*control.ConnectionLeaseAck, error) {
	if s.lease == nil {
		return nil, errDisconnected
	}
	call, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.lease.release(call, request)
}

type privateIngestListener struct {
	*net.UnixListener
}

func (l privateIngestListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		raw, err := conn.SyscallConn()
		var peer *syscall.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) {
				peer, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			})
		}
		if err == nil && peer != nil && int(peer.Uid) == os.Geteuid() {
			return conn, nil
		}
		_ = conn.Close()
	}
}

func serveUsageIngest(ctx context.Context, workerDir string, queue *usageQueue, access *accessQueue, lease *leaseBroker) error {
	socket := filepath.Join(workerDir, "ingest.sock")
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 || !privateSocket(info) {
			return errWorkerPath
		}
		if err = os.Remove(socket); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	server := grpc.NewServer(
		grpc.MaxRecvMsgSize(8<<20),
		grpc.MaxSendMsgSize(1<<20),
		grpc.MaxConcurrentStreams(16),
	)
	local.RegisterAgentIngestServer(server, &usageIngestServer{queue: queue, access: access, lease: lease})
	stop := context.AfterFunc(ctx, server.Stop)
	defer stop()
	err = server.Serve(privateIngestListener{listener})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func privateSocket(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}

func uploadUsage(ctx context.Context, client control.MachineControlClient, queue *usageQueue) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := uploadUsageOnce(ctx, client, queue); err != nil && ctx.Err() == nil {
			// Keep durable batches for the next authenticated session.
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func uploadUsageOnce(ctx context.Context, client control.MachineControlClient, queue *usageQueue) error {
	names, err := queue.pendingFiles()
	if err != nil || len(names) == 0 {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	stream, err := client.ReportUsage(callCtx)
	if err != nil {
		return err
	}
	for _, name := range names {
		batch, ok := queue.readBatchFile(name)
		if !ok {
			continue
		}
		if err = stream.Send(batch); err != nil {
			if errors.Is(err, io.EOF) {
				_, err = stream.Recv()
			}
			return err
		}
		ack, err := stream.Recv()
		if err != nil {
			return err
		}
		if !bytes.Equal(ack.GetBatchId(), batch.GetBatchId()) {
			return errFrame
		}
		if err = queue.complete(batch, ack.GetDisposition()); err != nil {
			return err
		}
	}
	_ = stream.CloseSend()
	return nil
}

func logUsageIngest(err error) {
	if err != nil {
		log.Print("usage ingest unavailable: ", err)
	}
}
