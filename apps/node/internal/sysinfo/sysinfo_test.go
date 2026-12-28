package sysinfo

import (
	"math"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestParseMeminfo(t *testing.T) {
	total, available := parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\n")
	if total != 1_024_000 || available != 409_600 {
		t.Fatalf("meminfo = %d/%d", total, available)
	}
	total, available = parseMeminfo("MemTotal: 100 kB\nMemFree: 20 kB\nBuffers: 3 kB\nCached: 7 kB\n")
	if total != 102_400 || available != 30_720 {
		t.Fatalf("fallback meminfo = %d/%d", total, available)
	}
	total, available = parseMeminfo("MemTotal: 18446744073709551615 kB\nMemAvailable: 1 kB\n")
	if total != math.MaxUint64 || available != 1024 {
		t.Fatalf("overflow meminfo = %d/%d", total, available)
	}
}

func TestParseLoadAndCPU(t *testing.T) {
	a, b, c := parseLoadAverage("1.234 2.5 99.9 1/120 123\n")
	if a != 1234 || b != 2500 || c != 99_900 {
		t.Fatalf("load = %d %d %d", a, b, c)
	}
	a, b, c = parseLoadAverage("NaN -1 bad 0/1 2\n")
	if a != 0 || b != 0 || c != 0 {
		t.Fatalf("invalid load accepted: %d %d %d", a, b, c)
	}
	parsed, ok := parseCPUStat("cpu0 1 2 3 4\ncpu 10 2 5 90 20 1 1 0 0 0\n")
	if !ok || parsed.total != 129 || parsed.idle != 110 {
		t.Fatalf("cpu = %+v/%v", parsed, ok)
	}
	if _, ok := parseCPUStat("cpu bad bad bad bad\n"); ok {
		t.Fatal("invalid cpu accepted")
	}
}

func TestCollectorBoundsAndDelta(t *testing.T) {
	c := &Collector{hostname: "node", cpuModel: "cpu", agentVersion: "test", logicalCPUs: 4}
	c.previousCPU = cpuTimes{total: 100, idle: 50}
	c.hasCPU = true
	s := c.Sample(time.Now())
	if s.Inventory.LogicalCPUs != 4 || s.Inventory.OS == "" || s.Inventory.Arch == "" || s.Inventory.AgentVersion != "test" {
		t.Fatalf("inventory = %+v", s.Inventory)
	}
	if s.Resources.MemoryUsed > s.Inventory.MemoryTotal || s.Resources.DiskUsed > s.Inventory.DiskTotal {
		t.Fatalf("usage exceeds capacity: %+v %+v", s.Inventory, s.Resources)
	}
	if runtime.GOOS == "linux" && (s.Inventory.MemoryTotal == 0 || s.Inventory.DiskTotal == 0) {
		t.Fatalf("linux totals unavailable: %+v", s.Inventory)
	}
}

func TestCleanTextBoundsControls(t *testing.T) {
	got := cleanText("  a\x00b\n"+strings.Repeat("x", 200), 16, "fallback")
	if len([]rune(got)) > 16 || strings.ContainsRune(got, '\x00') || strings.ContainsRune(got, '\n') {
		t.Fatalf("clean text = %q", got)
	}
	if cleanText(" \x00 ", 16, "fallback") != "fallback" {
		t.Fatal("missing fallback")
	}
}
