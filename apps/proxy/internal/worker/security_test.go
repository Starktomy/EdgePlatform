package worker

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sec "edge.local/platform/contracts/security"
)

func TestFilterReloadExpiryAndRevoke(t *testing.T) {
	w := &Worker{dir: t.TempDir()}
	write := func(rev uint64, sources ...sec.Denied) {
		data, _ := json.Marshal(sec.Filter{Machine: strings.Repeat("ab", 16), Revision: rev, Sources: sources})
		if err := os.WriteFile(filepath.Join(w.dir, sec.File), data, 0600); err != nil {
			t.Fatal(err)
		}
		w.loadFilter(false)
	}
	now := time.Now().Unix()
	write(2, sec.Denied{Source: "192.0.2.0/24", Expires: now + 60}, sec.Denied{Source: "2001:db8::/64", Expires: now})
	v4 := netip.MustParseAddr("::ffff:192.0.2.1")
	if !w.sourceDenied(v4) || w.sourceDenied(netip.MustParseAddr("2001:db8::2")) {
		t.Fatal("address normalization or expiry")
	}
	write(1)
	if !w.sourceDenied(v4) {
		t.Fatal("stale filter displaced live snapshot")
	}
	write(3)
	if w.sourceDenied(v4) {
		t.Fatal("revoke did not release source")
	}
}
