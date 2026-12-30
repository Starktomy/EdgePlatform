package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	sec "edge.local/platform/contracts/security"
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
