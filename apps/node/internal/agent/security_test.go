package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	pb "edge.local/platform/contracts/gen/control/v1"
	sec "edge.local/platform/contracts/security"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSecurityWorkerEvidence(t *testing.T) {
	dir := t.TempDir()
	p := sec.Plan{Machine: strings.Repeat("1", 32), Revision: 10, Rules: []sec.Rule{
		{Action: "deny", Services: []string{"host"}, Source: "192.0.2.1/32", Expires: time.Now().Unix() + 60},
		{Action: "deny", Services: []string{"ssh"}, Source: "192.0.2.2/32", Expires: time.Now().Unix() + 60},
		{Action: "exempt", Services: []string{"cdn"}, Source: "192.0.2.3/32", Expires: time.Now().Unix() + 60},
	}}
	if got := publishFilter(dir, "cdn", p); got != "pending" {
		t.Fatalf("unconfirmed worker %s", got)
	}
	blob, _ := filterFile(dir, sec.File, 65536)
	var f sec.Filter
	if json.Unmarshal(blob, &f) != nil || len(f.Sources) != 1 || f.Sources[0].Source != "192.0.2.1/32" {
		t.Fatal("wrong worker scope")
	}
	ack := filepath.Join(dir, sec.Ack)
	if err := syscall.Mkfifo(ack, 0600); err != nil {
		t.Fatal(err)
	}
	if publishFilter(dir, "cdn", p) != "pending" {
		t.Fatal("accepted FIFO")
	}
	if err := os.Remove(ack); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ack, []byte(f.Acknowledgement()), 0600); err != nil {
		t.Fatal(err)
	}
	if publishFilter(dir, "cdn", p) != "ready" {
		t.Fatal("missing acknowledgement")
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(ack, old, old); err != nil {
		t.Fatal(err)
	}
	if publishFilter(dir, "cdn", p) != "pending" {
		t.Fatal("accepted stale acknowledgement")
	}
}

type conflictClient struct {
	pb.MachineControlClient
	detailed bool
	attempts int
}

func (c *conflictClient) SyncSecurity(ctx context.Context, request *pb.SecurityReport, opts ...grpc.CallOption) (*pb.SecuritySnapshot, error) {
	c.attempts++
	var r sec.Report
	if err := json.Unmarshal(request.ReportJson, &r); err != nil {
		return nil, err
	}
	if len(r.Events) == 0 || (c.detailed && len(r.Events) == 1 && r.Events[0].ID == "safe") {
		return &pb.SecuritySnapshot{}, nil
	}
	st := status.New(codes.AlreadyExists, "conflict")
	if c.detailed {
		st, _ = st.WithDetails(&errdetails.PreconditionFailure{Violations: []*errdetails.PreconditionFailure_Violation{{Type: "SECURITY_EVENT_CONFLICT", Subject: "blocked"}}})
	}
	return nil, st.Err()
}

func TestConflictDoesNotBlockPolicyOrAcknowledgeRejectedEvents(t *testing.T) {
	for _, detailed := range []bool{true, false} {
		c := &conflictClient{detailed: detailed}
		local := []sec.Event{{ID: "blocked"}, {ID: "safe"}}
		report := sec.Report{Events: local}
		result, err := syncSecurityReport(t.Context(), c, &pb.Session{}, &report)
		if err != nil || result == nil || c.attempts != 2 || local[0].ID != "blocked" {
			t.Fatalf("policy unavailable: %v", err)
		}
		if detailed && (len(report.Events) != 1 || report.Events[0].ID != "safe") || !detailed && len(report.Events) != 0 {
			t.Fatal("would acknowledge a rejected event")
		}
	}
}
