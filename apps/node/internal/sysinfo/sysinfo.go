// Package sysinfo reads bounded, non-secret host information without invoking
// external programs. Failed probes return zero or unknown values and never
// prevent the node control session from running.
package sysinfo

import (
	"bufio"
	"io"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const maxProcFile = 64 << 10

type Inventory struct {
	Hostname     string
	OS           string
	Arch         string
	AgentVersion string
	LogicalCPUs  uint32
	CPUModel     string
	MemoryTotal  uint64
	DiskTotal    uint64
}

type Resources struct {
	CPUMillis       uint64
	MemoryUsed      uint64
	MemoryAvailable uint64
	DiskUsed        uint64
	DiskAvailable   uint64
	OpenFDs         uint64
	Load1Milli      uint32
	Load5Milli      uint32
	Load15Milli     uint32
}

type Snapshot struct {
	Inventory Inventory
	Resources Resources
}

type cpuTimes struct {
	total uint64
	idle  uint64
}

type Collector struct {
	hostname     string
	cpuModel     string
	agentVersion string
	logicalCPUs  uint32
	previousCPU  cpuTimes
	hasCPU       bool
}

func NewCollector(agentVersion string) *Collector {
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	if cpus > 4096 {
		cpus = 4096
	}
	c := &Collector{
		hostname:     hostname(),
		cpuModel:     cpuModel(),
		agentVersion: cleanText(agentVersion, 128, "unknown"),
		logicalCPUs:  uint32(cpus),
	}
	c.previousCPU, c.hasCPU = cpuStat()
	return c
}

// Sample collects one consistent point-in-time view. Every value is bounded;
// unavailable data remains zero and is explicitly tolerated by the API.
func (c *Collector) Sample(now time.Time) Snapshot {
	_ = now
	memTotal, memAvailable := memory()
	diskTotal, diskAvailable := disk()
	resources := Resources{
		MemoryAvailable: min(memAvailable, memTotal),
		DiskAvailable:   min(diskAvailable, diskTotal),
		OpenFDs:         openFDs(),
	}
	resources.MemoryUsed = memTotal - resources.MemoryAvailable
	resources.DiskUsed = diskTotal - resources.DiskAvailable
	resources.Load1Milli, resources.Load5Milli, resources.Load15Milli = loadAverage()
	if current, ok := cpuStat(); ok {
		if c.hasCPU && current.total > c.previousCPU.total && current.idle >= c.previousCPU.idle {
			busy := current.total - c.previousCPU.total
			idle := current.idle - c.previousCPU.idle
			if idle <= busy {
				busy -= idle
			} else {
				busy = 0
			}
			span := current.total - c.previousCPU.total
			millis := math.Round(float64(busy) / float64(span) * float64(c.logicalCPUs) * 1000)
			if !math.IsNaN(millis) && !math.IsInf(millis, 0) && millis > 0 {
				resources.CPUMillis = min(uint64(millis), uint64(c.logicalCPUs)*1000)
			}
		}
		c.previousCPU, c.hasCPU = current, true
	}
	return Snapshot{
		Inventory: Inventory{
			Hostname:     c.hostname,
			OS:           runtime.GOOS,
			Arch:         runtime.GOARCH,
			AgentVersion: c.agentVersion,
			LogicalCPUs:  c.logicalCPUs,
			CPUModel:     c.cpuModel,
			MemoryTotal:  memTotal,
			DiskTotal:    diskTotal,
		},
		Resources: resources,
	}
}

func hostname() string {
	name, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return cleanText(name, 253, "unknown")
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "model name", "Model", "Hardware":
			return cleanText(value, 255, "unknown")
		}
	}
	return "unknown"
}

func memory() (total, available uint64) {
	data, err := readProc("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	return parseMeminfo(string(data))
}

func parseMeminfo(data string) (total, available uint64) {
	values := make(map[string]uint64)
	for _, line := range strings.Split(data, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err == nil && (len(fields) == 1 || fields[1] == "kB") {
			values[key] = n
		}
	}
	total = saturatingMultiply(values["MemTotal"], 1024)
	if n, ok := values["MemAvailable"]; ok {
		available = saturatingMultiply(n, 1024)
	} else {
		available = saturatingAdd(saturatingMultiply(values["MemFree"], 1024),
			saturatingMultiply(saturatingAdd(values["Buffers"], values["Cached"]), 1024))
	}
	return total, min(available, total)
}

func disk() (total, available uint64) {
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil || stat.Bsize <= 0 {
		return 0, 0
	}
	unit := uint64(stat.Bsize)
	total = saturatingMultiply(stat.Blocks, unit)
	available = min(saturatingMultiply(stat.Bavail, unit), total)
	return total, available
}

func loadAverage() (one, five, fifteen uint32) {
	data, err := readProc("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	return parseLoadAverage(string(data))
}

func parseLoadAverage(data string) (one, five, fifteen uint32) {
	fields := strings.Fields(data)
	var out [3]uint32
	for i := 0; i < len(fields) && i < len(out); i++ {
		value, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			continue
		}
		value = math.Min(value, 1_000_000)
		out[i] = uint32(math.Round(value * 1000))
	}
	return out[0], out[1], out[2]
}

func cpuStat() (cpuTimes, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "cpu ") {
			return parseCPUStat(line)
		}
	}
	return cpuTimes{}, false
}

func parseCPUStat(data string) (cpuTimes, bool) {
	for _, line := range strings.Split(data, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		if len(fields) < 4 {
			return cpuTimes{}, false
		}
		var values [8]uint64
		for i := range values {
			if i >= len(fields) {
				break
			}
			value, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			values[i] = value
		}
		total := uint64(0)
		for _, value := range values {
			total = saturatingAdd(total, value)
		}
		idle := saturatingAdd(values[3], values[4])
		return cpuTimes{total: total, idle: min(idle, total)}, true
	}
	return cpuTimes{}, false
}

func openFDs() uint64 {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	// The directory fd opened by ReadDir is included in most implementations;
	// it is harmless if the count is one above the true steady-state value.
	return uint64(len(entries))
}

func readProc(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProcFile+1))
	if err != nil || len(data) > maxProcFile {
		return nil, os.ErrInvalid
	}
	return data, nil
}

func cleanText(value string, limit int, fallback string) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value))
	runes := []rune(value)
	if len(runes) == 0 {
		return fallback
	}
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return string(runes)
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

func saturatingMultiply(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > math.MaxUint64/b {
		return math.MaxUint64
	}
	return a * b
}
