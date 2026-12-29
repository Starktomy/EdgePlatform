package worker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"edge.local/platform/apps/proxy/internal/limits"
	control "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/protobuf/proto"
)

func TestForwardTrafficPersistsImmutableUsageBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "usage-response")
	}))
	t.Cleanup(server.Close)
	target := server.Listener.Addr().String()
	f := newFixture(t, target)
	w := f.open()
	result, err := w.Execute(context.Background(), f.request(f.plan(1, 1, hash(t, "usage-pass"))))
	must(t, err)
	if result.State != control.ResultState_VERIFIED {
		t.Fatalf("execute result = %v", result)
	}

	conn := f.requestHTTP("CONNECT", target, "usage-pass", 200)
	_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", target)
	must(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	must(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	must(t, err)
	_ = conn.Close()
	time.Sleep(20 * time.Millisecond)

	w.mu.Lock()
	err = w.captureUsageLocked(time.Now())
	w.mu.Unlock()
	must(t, err)
	pending, err := w.usage.pending()
	must(t, err)
	if len(pending) != 1 || pending[0].Sequence != 1 || len(pending[0].AssignmentId) != 16 {
		t.Fatalf("pending usage = %v", pending)
	}
	lines := new(control.UsageLines)
	must(t, proto.Unmarshal(pending[0].Payload, lines))
	if len(lines.Lines) != 1 {
		t.Fatalf("usage lines = %v", lines.Lines)
	}
	line := lines.Lines[0]
	if hex.EncodeToString(line.PrincipalId) != hex.EncodeToString(f.principal) ||
		hex.EncodeToString(line.EntitlementId) != hex.EncodeToString(f.entitlement) ||
		line.CredentialGeneration != 1 || line.UploadBytes == 0 || line.DownloadBytes == 0 ||
		line.Quantity != line.UploadBytes+line.DownloadBytes || line.Metric != "proxy_transfer" {
		t.Fatalf("usage line = %+v", line)
	}
	must(t, w.usage.acknowledge(pending[0].BatchId, control.Disposition_STORED))
	pending, err = w.usage.pending()
	must(t, err)
	if len(pending) != 0 {
		t.Fatalf("pending after ack = %v", pending)
	}
}

func TestCountingWriterStopsAtQuotaLimit(t *testing.T) {
	var output bytes.Buffer
	limit := limits.NewQuota(5)
	writer := countingWriter{writer: &output, quota: limit, upload: true}
	n, err := writer.Write([]byte("abc"))
	must(t, err)
	if n != 3 || output.String() != "abc" {
		t.Fatalf("first write = %d %q", n, output.String())
	}
	n, err = writer.Write([]byte("def"))
	if n != 0 || !errors.Is(err, errQuotaExceeded) || output.String() != "abc" {
		t.Fatalf("second write = %d %q %v", n, output.String(), err)
	}
}
