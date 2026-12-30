package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	control "edge.local/platform/contracts/gen/control/v1"
	"edge.local/platform/contracts/wafevidence"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	accessDirName       = "cdn-access"
	accessQuarantine    = "quarantine"
	maxAccessBatchSize  = 512
	maxAccessBatchBytes = 4 << 20
	maxAccessPath       = 2048
	maxPendingAccess    = 4096
)

type accessQueue struct {
	mu  sync.Mutex
	dir string
}

func newAccessQueue(stateDir string) (*accessQueue, error) {
	q := &accessQueue{dir: filepath.Join(stateDir, accessDirName)}
	if err := prepareUsageDir(q.dir); err != nil {
		return nil, err
	}
	if err := prepareUsageDir(filepath.Join(q.dir, accessQuarantine)); err != nil {
		return nil, err
	}
	return q, nil
}

func (q *accessQueue) store(batch *control.CDNAccessBatch) (control.Disposition, error) {
	if !validAccessBatch(batch) {
		return control.Disposition_QUARANTINE, nil
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	if err != nil || len(raw) > maxAccessBatchBytes {
		return control.Disposition_QUARANTINE, nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	name := accessFileName(batch.BatchId)
	path := filepath.Join(q.dir, name)
	if _, err = os.Lstat(path); err == nil {
		prior, readErr := readAccessFile(path)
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
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return control.Disposition_RETRY, err
	}
	pending := 0
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".batch" {
			pending++
		}
	}
	if pending >= maxPendingAccess {
		return control.Disposition_RETRY, errDisconnected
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

func accessFileName(id []byte) string {
	return hex.EncodeToString(id) + ".batch"
}

func readAccessFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() ||
		info.Size() <= 0 || info.Size() > maxAccessBatchBytes {
		return nil, errWorkerPath
	}
	return os.ReadFile(path)
}

// Snapshot filenames only. The API accepts independent sequences out of
// order, so a disconnected node can drain its backlog one payload at a time.
func (q *accessQueue) pending() ([]string, error) {
	entries, err := os.ReadDir(q.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && len(name) == 32+len(".batch") && filepath.Ext(name) == ".batch" {
			names = append(names, name)
		}
	}
	return names, nil
}

func (q *accessQueue) load(name string) (*control.CDNAccessBatch, error) {
	if filepath.Base(name) != name || len(name) != 32+len(".batch") || filepath.Ext(name) != ".batch" {
		return nil, errWorkerPath
	}
	raw, err := readAccessFile(filepath.Join(q.dir, name))
	if err != nil {
		return nil, err
	}
	batch := new(control.CDNAccessBatch)
	if proto.Unmarshal(raw, batch) != nil || accessFileName(batch.BatchId) != name || !validAccessBatch(batch) {
		return nil, errWorker
	}
	return batch, nil
}

func (q *accessQueue) complete(batch *control.CDNAccessBatch, disposition control.Disposition) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	name := accessFileName(batch.BatchId)
	source := filepath.Join(q.dir, name)
	switch disposition {
	case control.Disposition_STORED, control.Disposition_DUPLICATE:
		err := os.Remove(source)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	case control.Disposition_QUARANTINE, control.Disposition_SUPERSEDED:
		return os.Rename(source, filepath.Join(q.dir, accessQuarantine, name))
	default:
		return errDisconnected
	}
}

func validAccessID(value []byte) bool {
	return len(value) == 16 && [16]byte(value) != [16]byte{}
}

func validAccessBatch(batch *control.CDNAccessBatch) bool {
	if batch == nil || !validAccessID(batch.BatchId) || !validAccessID(batch.AssignmentId) ||
		!validAccessID(batch.SiteId) || batch.Sequence == 0 || batch.PolicyRevision == 0 ||
		batch.FromUnixMs <= 0 || batch.ToUnixMs < batch.FromUnixMs || batch.ToUnixMs-batch.FromUnixMs > 86_400_000 ||
		len(batch.Payload) == 0 || len(batch.Payload) > maxAccessBatchBytes ||
		len(batch.PayloadSha256) != sha256.Size || len(batch.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	sum := sha256.Sum256(batch.Payload)
	if !bytes.Equal(sum[:], batch.PayloadSha256) {
		return false
	}
	var payload control.CDNAccessLines
	if proto.Unmarshal(batch.Payload, &payload) != nil || len(payload.ProtoReflect().GetUnknown()) != 0 ||
		len(payload.Lines) == 0 || len(payload.Lines) > maxAccessBatchSize {
		return false
	}
	seen := make(map[string]bool, len(payload.Lines))
	for _, line := range payload.Lines {
		if !validAccessLine(line, batch.FromUnixMs, batch.ToUnixMs) {
			return false
		}
		key := string(line.RequestId)
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func validAccessLine(line *control.CDNAccessLine, from, to int64) bool {
	if line == nil || !wafevidence.Valid(line) || !validAccessID(line.RequestId) || line.SampledAtUnixMs < from || line.SampledAtUnixMs > to ||
		line.Status < 100 || line.Status > 599 || line.DurationMs > 86_400_000 ||
		!validAccessMethod(line.Method) ||
		len(line.Path) == 0 || len(line.Path) > maxAccessPath || !utf8.ValidString(line.Path) ||
		!strings.HasPrefix(line.Path, "/") || strings.ContainsAny(line.Path, "?#") || strings.IndexFunc(line.Path, isAccessControl) >= 0 ||
		len(line.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	switch line.Cache {
	case control.CDNAccessLine_CACHE_STATUS_HIT, control.CDNAccessLine_CACHE_STATUS_MISS,
		control.CDNAccessLine_CACHE_STATUS_BYPASS:
		return true
	default:
		return false
	}
}

func validAccessMethod(value string) bool {
	if len(value) == 0 || len(value) > 16 {
		return false
	}
	for index := range len(value) {
		character := value[index]
		if character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' ||
			character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func isAccessControl(value rune) bool {
	return value < 0x20 || value == 0x7f
}

func (s *usageIngestServer) SubmitCDNAccess(ctx context.Context, batch *control.CDNAccessBatch) (*control.CDNAccessAck, error) {
	_ = ctx
	if s.access == nil {
		return nil, status.Error(codes.PermissionDenied, "CDN access ingest disabled for this worker")
	}
	disposition, err := s.access.store(batch)
	if err != nil {
		return nil, err
	}
	return &control.CDNAccessAck{BatchId: append([]byte(nil), batch.BatchId...), Disposition: disposition}, nil
}

func uploadAccess(ctx context.Context, client control.MachineControlClient, queue *accessQueue) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := uploadAccessOnce(ctx, client, queue); err != nil && ctx.Err() == nil {
			// Pending files remain durable until the next authenticated session.
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func uploadAccessOnce(ctx context.Context, client control.MachineControlClient, queue *accessQueue) error {
	pending, err := queue.pending()
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	stream, err := client.ReportCDNAccess(ctx)
	if err != nil {
		return err
	}
	var readErr error
	sent := 0
	for _, name := range pending {
		if sent == 256 {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := queue.load(name)
		if err != nil {
			// Keep the unreadable file for diagnosis and drain healthy ones.
			readErr = err
			continue
		}
		if err = stream.Send(batch); err != nil {
			if errors.Is(err, io.EOF) {
				_, err = stream.Recv()
			}
			return err
		}
		sent++
		ack, err := stream.Recv()
		if err != nil {
			return err
		}
		if !bytes.Equal(ack.BatchId, batch.BatchId) {
			return errFrame
		}
		if err = queue.complete(batch, ack.Disposition); err != nil {
			return err
		}
	}
	_ = stream.CloseSend()
	return readErr
}
