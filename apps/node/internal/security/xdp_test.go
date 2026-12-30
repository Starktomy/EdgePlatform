package security

import (
	"errors"
	"net"
	"os"
	"testing"

	sec "edge.local/platform/contracts/security"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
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
	target, err := net.InterfaceByName("edge-swap")
	if err != nil {
		t.Fatal(err)
	}
	identity := func() (link.ID, uint32) {
		l, err := link.LoadPinnedLink(pin+"/link", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		info, err := l.Info()
		if err != nil {
			t.Fatal(err)
		}
		return info.ID, info.XDP().Ifindex
	}
	initial, _ := identity()
	swap := func(object string, populate func(map[string]*ebpf.Map) error) error {
		return updateXDP(target.Index, pin, object, populate)
	}
	good := func(map[string]*ebpf.Map) error { return nil }
	object := os.Getenv("EDGE_GUARD_OBJECT")
	if err := updateXDP(target.Index, other, object, good); err != nil {
		t.Fatal(err)
	}
	defer detach(other)
	if err := swap(object, good); err == nil {
		t.Fatal("stole occupied target")
	}
	if id, _ := identity(); id != initial {
		t.Fatal("occupied target displaced active link")
	}
	if err := detach(other); err != nil {
		t.Fatal(err)
	}
	if err := swap("no-such-object", good); err == nil {
		t.Fatal("bad object accepted")
	}
	if id, _ := identity(); id != initial {
		t.Fatal("failed load displaced active link")
	}
	if err := swap(object, func(map[string]*ebpf.Map) error { return sec.ErrInvalid }); !errors.Is(err, sec.ErrInvalid) {
		t.Fatal(err)
	}
	if id, _ := identity(); id != initial {
		t.Fatal("failed policy displaced active link")
	}
	if err := swap(object, good); err != nil {
		t.Fatal(err)
	}
	if _, index := identity(); index != uint32(target.Index) {
		t.Fatal("wrong new attachment")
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
