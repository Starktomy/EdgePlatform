package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"os"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	control "edge.local/platform/contracts/gen/control/v1"
)

func TestAccessQueuePersistsDeduplicatesAndQuarantines(t *testing.T) {
	state := t.TempDir()
	mustMode(t, state, 0700)
	queue, err := newAccessQueue(state)
	mustUsage(t, err)
	batch := testAccessBatch(t, 1)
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
	conflict := testAccessBatch(t, 2)
	conflict.BatchId = append([]byte(nil), batch.BatchId...)
	disposition, err = queue.store(conflict)
	mustUsage(t, err)
	if disposition != control.Disposition_QUARANTINE {
		t.Fatalf("conflict disposition = %v", disposition)
	}
	reopened, err := newAccessQueue(state)
	mustUsage(t, err)
	pending, err := reopened.pending()
	mustUsage(t, err)
	if len(pending) != 1 || pending[0] != accessFileName(batch.BatchId) {
		t.Fatalf("pending after reopen = %v", pending)
	}
	loaded, err := reopened.load(pending[0])
	mustUsage(t, err)
	if !bytes.Equal(loaded.BatchId, batch.BatchId) || !bytes.Equal(loaded.Payload, batch.Payload) {
		t.Fatal("batch content changed after restart")
	}
	mustUsage(t, reopened.complete(batch, control.Disposition_STORED))
	pending, err = reopened.pending()
	mustUsage(t, err)
	if len(pending) != 0 {
		t.Fatalf("pending after ack = %v", pending)
	}
	next := testAccessBatch(t, 2)
	disposition, err = reopened.store(next)
	mustUsage(t, err)
	if disposition != control.Disposition_STORED {
		t.Fatalf("next store disposition = %v", disposition)
	}
	mustUsage(t, reopened.complete(next, control.Disposition_SUPERSEDED))
	pending, err = reopened.pending()
	mustUsage(t, err)
	if len(pending) != 0 {
		t.Fatalf("superseded batch remained pending: %v", pending)
	}
	if _, err = os.Stat(accessFileNameForTest(state, next.BatchId)); !os.IsNotExist(err) {
		t.Fatalf("superseded source remained: %v", err)
	}
}

func TestAccessBatchValidationRejectsAmbiguousOrUnsafeRecords(t *testing.T) {
	batch := testAccessBatch(t, 1)
	if !validAccessBatch(batch) {
		t.Fatal("valid access batch rejected")
	}
	cases := map[string]func(*control.CDNAccessBatch){
		"bad hash":             func(b *control.CDNAccessBatch) { b.PayloadSha256[0] ^= 1 },
		"zero policy revision": func(b *control.CDNAccessBatch) { b.PolicyRevision = 0 },
		"zero ID":              func(b *control.CDNAccessBatch) { b.BatchId = make([]byte, 16) },
		"overlong window":      func(b *control.CDNAccessBatch) { b.ToUnixMs += 86_400_001 },
		"missing site":         func(b *control.CDNAccessBatch) { b.SiteId = nil },
	}
	for name, mutate := range cases {
		copy := proto.Clone(batch).(*control.CDNAccessBatch)
		mutate(copy)
		if validAccessBatch(copy) {
			t.Errorf("%s accepted", name)
		}
	}
	invalidLine := func(mutate func(*control.CDNAccessLine)) {
		t.Helper()
		var payload control.CDNAccessLines
		mustUsage(t, proto.Unmarshal(batch.Payload, &payload))
		mutate(payload.Lines[0])
		raw, err := proto.Marshal(&payload)
		mustUsage(t, err)
		copy := proto.Clone(batch).(*control.CDNAccessBatch)
		copy.Payload = raw
		sum := sha256.Sum256(raw)
		copy.PayloadSha256 = sum[:]
		if validAccessBatch(copy) {
			t.Fatal("unsafe access line accepted")
		}
	}
	invalidLine(func(line *control.CDNAccessLine) { line.Path = "/test?token=redacted" })
	invalidLine(func(line *control.CDNAccessLine) { line.Method = "GET /bad" })
	invalidLine(func(line *control.CDNAccessLine) { line.Path = "/bad\nheader" })
	invalidLine(func(line *control.CDNAccessLine) { line.Cache = control.CDNAccessLine_CACHE_STATUS_UNSPECIFIED })
	invalidLine(func(line *control.CDNAccessLine) { line.SampledAtUnixMs = batch.ToUnixMs + 1 })
}

func TestAccessIngestAndAuthenticatedUploadCompleteQueue(t *testing.T) {
	state := t.TempDir()
	mustMode(t, state, 0700)
	queue, err := newAccessQueue(state)
	mustUsage(t, err)
	batch := testAccessBatch(t, 1)
	serverSide := &accessUploadServer{queue: queue}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	control.RegisterMachineControlServer(server, serverSide)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := grpc.DialContext(ctx, "bufnet", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		return listener.Dial()
	}), grpc.WithInsecure())
	mustUsage(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	disposition, err := queue.store(batch)
	mustUsage(t, err)
	if disposition != control.Disposition_STORED {
		t.Fatalf("store disposition = %v", disposition)
	}
	mustUsage(t, uploadAccessOnce(ctx, control.NewMachineControlClient(conn), queue))
	pending, err := queue.pending()
	mustUsage(t, err)
	if len(pending) != 0 || serverSide.count != 1 {
		t.Fatalf("pending=%d received=%d", len(pending), serverSide.count)
	}
}

type accessUploadServer struct {
	control.UnimplementedMachineControlServer
	queue *accessQueue
	count int
}

func (s *accessUploadServer) ReportCDNAccess(stream control.MachineControl_ReportCDNAccessServer) error {
	batch, err := stream.Recv()
	if err != nil {
		return err
	}
	s.count++
	if err = s.queue.complete(batch, control.Disposition_STORED); err != nil {
		return err
	}
	return stream.Send(&control.CDNAccessAck{BatchId: batch.BatchId, Disposition: control.Disposition_STORED})
}

func testAccessBatch(t *testing.T, sequence uint64) *control.CDNAccessBatch {
	t.Helper()
	at := int64(1_700_000_000_000)
	payload, err := proto.Marshal(&control.CDNAccessLines{Lines: []*control.CDNAccessLine{{
		RequestId: random(16), SampledAtUnixMs: at, Status: 200, Method: "GET", Path: "/index.html",
		DeliveredBytes: sequence * 1024, Cache: control.CDNAccessLine_CACHE_STATUS_HIT, DurationMs: 7,
	}}})
	mustUsage(t, err)
	sum := sha256.Sum256(payload)
	return &control.CDNAccessBatch{BatchId: random(16), AssignmentId: random(16), SiteId: random(16),
		Sequence: sequence, FromUnixMs: at, ToUnixMs: at, Payload: payload, PayloadSha256: sum[:], PolicyRevision: 4}
}

func accessFileNameForTest(state string, id []byte) string {
	return state + "/" + accessDirName + "/" + accessFileName(id)
}
