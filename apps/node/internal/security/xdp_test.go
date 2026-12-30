package security

import (
	"errors"
	"os"
	"testing"

	sec "edge.local/platform/contracts/security"
)

// Run with the helper unit's capability bounding set, without CAP_SYS_ADMIN.
func TestRestrictedXDP(t *testing.T) {
	if os.Getenv("EDGE_GUARD_RESTRICTED") != "1" {
		t.Skip("requires a disconnected interface and private bpffs")
	}
	c, s := fixture()
	const pin = "/sys/fs/bpf/edge_guard_restricted"
	load := func(dir string) error {
		return applyXDP(c, s.Plan, &sec.Report{}, 1000, dir, os.Getenv("EDGE_GUARD_OBJECT"))
	}
	if err := load(pin); err != nil {
		t.Fatal(err)
	}
	defer detach(pin)
	if err := privatePins(pin); err != nil {
		t.Fatal(err)
	}
	// A second owner must fail without displacing the first or leaking pins.
	const other = pin + "_other"
	if err := load(other); err == nil {
		t.Fatal("replaced an existing attachment")
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed attachment left objects behind", err)
	}
	c.Mode = "enforce"
	s.Plan.Revision++
	if err := load(pin); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pin+"/edge_counts", pin+"/spare"); err != nil {
		t.Fatal(err)
	}
	if err := load(pin); err == nil {
		t.Fatal("accepted an incomplete map set")
	}
	if err := os.Rename(pin+"/spare", pin+"/edge_counts"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := detach(pin); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(pin); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("pin directory not removed", err)
		}
	}
}
