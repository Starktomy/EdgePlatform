package agent

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestUsageQueueDurableHandoffAndConflictDetection(t *testing.T) {
	state := t.TempDir()
	mustMode(t, state, 0700)
	queue, err := newUsageQueue(state)
	mustUsage(t, err)
	batch := testUsageBatch(t, 1)
	disposition, err := queue.store(batch)
	mustUsage(t, err)
	if disposition != control.Disposition_STORED {
		t.Fatalf("store disposition = %v", disposition)
	}
	disposition, err = queue.store(batch)
	mustUsage(t, err)
	if disposition != control.Disposition_DUPLICATE {
		t.Fatalf("duplicate disposition = %v", disposition)
	}
	conflict := testUsageBatch(t, 2)
	conflict.BatchId = append([]byte(nil), batch.BatchId...)
	disposition, err = queue.store(conflict)
	mustUsage(t, err)
	if disposition != control.Disposition_QUARANTINE {
		t.Fatalf("conflict disposition = %v", disposition)
	}
	pending, err := queue.pending()
	mustUsage(t, err)
	if len(pending) != 1 || !bytes.Equal(pending[0].BatchId, batch.BatchId) {
		t.Fatalf("pending = %v", pending)
	}
	mustUsage(t, queue.complete(batch, control.Disposition_STORED))
	pending, err = queue.pending()
	mustUsage(t, err)
	if len(pending) != 0 {
		t.Fatalf("pending after acknowledge = %v", pending)
	}
	info, err := os.Stat(filepath.Join(state, usageDirName))
	mustUsage(t, err)
	if info.Mode().Perm() != 0700 {
		t.Fatalf("usage directory mode = %o", info.Mode().Perm())
	}
}

func testUsageBatch(t *testing.T, seq uint64) *control.UsageBatch {
	t.Helper()
	payload, err := proto.Marshal(&control.UsageLines{Lines: []*control.UsageLine{{
		EntitlementId: random(16), ResourceId: random(16), Metric: "proxy_transfer",
		UploadBytes: seq, DownloadBytes: seq, Quantity: seq * 2,
	}}})
	mustUsage(t, err)
	sum := sha256.Sum256(payload)
	return &control.UsageBatch{
		BatchId: random(16), AssignmentId: random(16), MeterEpoch: random(16), Sequence: seq,
		FromUnixMs: 1, ToUnixMs: 2, Payload: payload, PayloadSha256: sum[:], PolicyRevision: 1,
	}
}

func mustUsage(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mustMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}
