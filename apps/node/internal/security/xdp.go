package security

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	sec "edge.local/platform/contracts/security"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Pin the link, program and maps in a private bpffs directory. Reopening
// objects by global ID requires CAP_SYS_ADMIN on some supported kernels.
const pinPath = "/sys/fs/bpf/edge_node_guard_v1"
const objectPath = "/opt/edge-node/current/edge_filter.bpf.o"

type xdpListener struct {
	Index            uint32
	Port             uint16
	Family, Protocol uint8
	Destination      [16]byte
}
type xdpSource struct {
	Listener xdpListener
	Source   [16]byte
}
type xdpDenyV1 struct{ Generation, End uint64 }
type xdpDeny struct{ Generation, PrevGeneration, End uint64 }
type xdpPolicy struct {
	Generation, End  uint64
	Action, Reserved uint32
}
type xdpCounts struct{ Observed, Dropped uint64 }

var guardMaps = [...]string{"edge_listeners", "edge_denies", "edge_counts"}

func privatePins(dir string) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != 0 || st.Mode&0077 != 0 {
		return sec.ErrInvalid
	}
	return nil
}

func installXDP(index int, dir, object string) error {
	if !trusted(object) {
		return sec.ErrInvalid
	}
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		return err
	}
	col, err := ebpf.NewCollection(spec)
	if err != nil {
		return err
	}
	defer col.Close()
	prog := col.Programs["edge_filter"]
	if prog == nil {
		return sec.ErrInvalid
	}
	// Try native driver XDP first; fall back to generic SKB mode if unsupported.
	l, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: index, Flags: link.XDPDriverMode})
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
		l, err = link.AttachXDP(link.XDPOptions{Program: prog, Interface: index, Flags: link.XDPGenericMode})
	}
	if err != nil {
		return err
	}
	defer l.Close()
	if err := prog.Pin(filepath.Join(dir, "edge_filter")); err != nil {
		return err
	}
	for _, name := range guardMaps {
		m := col.Maps[name]
		if m == nil {
			return sec.ErrInvalid
		}
		if err := m.Pin(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	// Publish the link last. An interrupted install leaves no live attachment.
	return l.Pin(filepath.Join(dir, "link"))
}

var errChangeXDP = errors.New("XDP interface changed")

func openXDP(index int, dir, object string) (map[string]*ebpf.Map, error) {
	var fs unix.Statfs_t
	if unix.Statfs(filepath.Dir(dir), &fs) != nil || fs.Type != unix.BPF_FS_MAGIC {
		return nil, sec.ErrInvalid
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := privatePins(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "link")
	l, err := link.LoadPinnedLink(path, nil)
	if errors.Is(err, os.ErrNotExist) {
		// Recover only our own incomplete installation under the helper lock.
		if err = removeObjects(dir); err != nil {
			return nil, err
		}
		if err = installXDP(index, dir, object); err != nil {
			return nil, errors.Join(err, removeObjects(dir), os.Remove(dir))
		}
		l, err = link.LoadPinnedLink(path, nil)
	}
	if err != nil {
		return nil, err
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil || info.XDP() == nil {
		return nil, sec.ErrInvalid
	}
	if int(info.XDP().Ifindex) != index {
		return nil, errChangeXDP
	}
	prog, err := ebpf.LoadPinnedProgram(filepath.Join(dir, "edge_filter"), nil)
	if err != nil {
		return nil, err
	}
	defer prog.Close()
	pi, err := prog.Info()
	if err != nil || pi.Name != "edge_filter" {
		return nil, sec.ErrInvalid
	}
	id, ok := pi.ID()
	if !ok || id != info.Program {
		return nil, sec.ErrInvalid
	}
	ids, ok := pi.MapIDs()
	if !ok {
		return nil, sec.ErrInvalid
	}
	maps := map[string]*ebpf.Map{}
	for _, name := range guardMaps {
		m, err := ebpf.LoadPinnedMap(filepath.Join(dir, name), nil)
		if err != nil {
			closeMaps(maps)
			return nil, err
		}
		maps[name] = m
		meta, err := m.Info()
		if err != nil || meta.Name != name {
			closeMaps(maps)
			return nil, sec.ErrInvalid
		}
		if id, ok := meta.ID(); !ok || !slices.Contains(ids, id) {
			closeMaps(maps)
			return nil, sec.ErrInvalid
		}
	}
	return maps, nil
}

func closeMaps(maps map[string]*ebpf.Map) {
	for _, m := range maps {
		m.Close()
	}
}

func removeObjects(dir string) error {
	var result error
	for _, name := range append(guardMaps[:], "edge_filter") {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func detach(dir string) error {
	return errors.Join(detachPins(dir), detachPins(dir+"_next"))
}

func detachPins(dir string) error {
	err := privatePins(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var fs unix.Statfs_t
	if unix.Statfs(filepath.Dir(dir), &fs) != nil || fs.Type != unix.BPF_FS_MAGIC {
		return sec.ErrInvalid
	}
	// Earlier versions stored only a link at the reserved path. Permit an
	// explicit reset to remove it, but never adopt it as a new installation.
	legacy := err != nil && trusted(dir)
	if err != nil && !legacy {
		return err
	}
	path := filepath.Join(dir, "link")
	if legacy {
		path = dir
	}
	l, err := link.LoadPinnedLink(path, nil)
	if err == nil {
		defer l.Close()
		if info, err := l.Info(); err != nil || info.XDP() == nil {
			return sec.ErrInvalid
		}
		if err = l.Unpin(); err != nil || legacy {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) || legacy {
		return err
	}
	return errors.Join(removeObjects(dir), os.Remove(dir))
}

func xdpEntries(c Config, plan sec.Plan, index int, now int64, boot uint64) (map[xdpListener]xdpPolicy, map[xdpSource]xdpDeny) {
	targets := map[xdpListener]xdpPolicy{}
	denies := map[xdpSource]xdpDeny{}
	for _, l := range c.Listeners {
		if !l.XDP {
			continue
		}
		dst := xdpListener{Index: uint32(index), Port: l.Port, Family: 4, Protocol: unix.IPPROTO_TCP}
		if l.Address.Is6() {
			dst.Family = 6
		}
		if l.Protocol == "udp" {
			dst.Protocol = unix.IPPROTO_UDP
		}
		copy(dst.Destination[:], l.Address.AsSlice())
		p := xdpPolicy{Generation: plan.Revision, Action: 1, End: boot + 60*uint64(time.Second)}
		if c.Mode == "enforce" {
			p.Action = 2
		}
		targets[dst] = p
		for _, r := range plan.Rules {
			if r.Action != "deny" || !r.Applies(l.Service) || r.Expires <= now {
				continue
			}
			source := netip.MustParsePrefix(r.Source)
			if source.Bits() != source.Addr().BitLen() || source.Addr().BitLen() != l.Address.BitLen() {
				continue
			}
			key := xdpSource{Listener: dst}
			copy(key.Source[:], source.Addr().AsSlice())
			end := boot + uint64(r.Expires-now)*uint64(time.Second)
			if end > denies[key].End {
				denies[key] = xdpDeny{Generation: plan.Revision, End: end}
			}
		}
	}
	return targets, denies
}

func removeOld[K comparable, V any](m *ebpf.Map, desired map[K]V) error {
	it := m.Iterate()
	var k K
	var v V
	var stale []K
	for it.Next(&k, &v) {
		if _, ok := desired[k]; !ok {
			stale = append(stale, k)
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, key := range stale {
		if err := m.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

// The listener is the commit point. A retry after a partial write can find
// the live generation in either field of a staged deny.
func stageDeny(next, old xdpDeny, active uint64) xdpDeny {
	if active != next.Generation && (active == old.Generation || active == old.PrevGeneration) {
		next.PrevGeneration = active
	}
	return next
}

func syncXDPRules(targets, sources *ebpf.Map, listeners map[xdpListener]xdpPolicy, denies map[xdpSource]xdpDeny) error {
	active := make(map[xdpListener]uint64)
	it := targets.Iterate()
	var listener xdpListener
	var policy xdpPolicy
	for it.Next(&listener, &policy) {
		active[listener] = policy.Generation
	}
	if err := it.Err(); err != nil {
		return err
	}
	switch sources.ValueSize() {
	case 16:
		// A v1.0.0 program can remain pinned across a helper upgrade. It
		// supports one generation per source. Keep the generation stable on
		// retained listeners until the link is recreated with the new ABI.
		legacy := make(map[xdpSource]xdpDenyV1, len(denies))
		for k, v := range listeners {
			if gen := active[k]; gen != 0 {
				v.Generation = gen
				listeners[k] = v
			}
		}
		for k, v := range denies {
			legacy[k] = xdpDenyV1{Generation: listeners[k.Listener].Generation, End: v.End}
		}
		return publishXDPRules(targets, sources, listeners, legacy)
	case 24:
		it := sources.Iterate()
		var k xdpSource
		var old xdpDeny
		for it.Next(&k, &old) {
			if next, ok := denies[k]; ok {
				denies[k] = stageDeny(next, old, active[k.Listener])
			}
		}
		if err := it.Err(); err != nil {
			return err
		}
		return publishXDPRules(targets, sources, listeners, denies)
	default:
		return sec.ErrInvalid
	}
}

func publishXDPRules[V xdpDenyV1 | xdpDeny](targets, sources *ebpf.Map, listeners map[xdpListener]xdpPolicy, denies map[xdpSource]V) error {
	for k, v := range denies {
		if err := sources.Put(k, v); err != nil {
			return err
		}
	}
	for k, v := range listeners {
		if err := targets.Put(k, v); err != nil {
			return err
		}
	}
	if err := removeOld(sources, denies); err != nil {
		return err
	}
	return removeOld(targets, listeners)
}

func applyXDP(c Config, p sec.Plan, r *sec.Report, now int64, pin, object string) error {
	iface, err := net.InterfaceByName(c.Interface)
	if err != nil || iface.Flags&net.FlagLoopback != 0 {
		return sec.ErrInvalid
	}
	for _, l := range c.Listeners {
		if l.XDP && !localAddress(iface, l.Address) {
			return sec.ErrInvalid
		}
	}
	if p.Revision == 0 {
		return sec.ErrInvalid
	}
	var ts unix.Timespec
	if err = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return err
	}
	listeners, denies := xdpEntries(c, p, iface.Index, now, uint64(ts.Nano()))
	return updateXDP(iface.Index, pin, object, func(maps map[string]*ebpf.Map) error {
		if err := syncXDPRules(maps["edge_listeners"], maps["edge_denies"], listeners, denies); err != nil {
			return err
		}
		if c.Mode == "enforce" {
			for _, rule := range p.Rules {
				if rule.Action != "deny" || rule.Expires <= now {
					continue
				}
				source := netip.MustParsePrefix(rule.Source)
				if source.Bits() == source.Addr().BitLen() {
					continue
				}
				for _, l := range c.Listeners {
					if l.XDP && rule.Applies(l.Service) && source.Addr().BitLen() == l.Address.BitLen() {
						r.XDP = "partial"
						break
					}
				}
				if r.XDP == "partial" {
					break
				}
			}
		}
		var counts []xdpCounts
		if err = maps["edge_counts"].Lookup(uint32(0), &counts); err != nil {
			return err
		}
		for _, n := range counts {
			r.Dropped += n.Dropped
			r.Observed += n.Observed
		}
		return nil
	})
}

// The helper holds the exclusive state lock. Keep the live attachment pinned
// until the candidate link, map identity, policy and counters are all verified.
func updateXDP(index int, pin, object string, populate func(map[string]*ebpf.Map) error) error {
	staged := pin + "_next"
	if err := detachPins(staged); err != nil {
		return err
	}
	if _, statErr := os.Lstat(pin); errors.Is(statErr, os.ErrNotExist) {
		maps, err := openXDP(index, staged, object)
		if err != nil {
			return errors.Join(err, detachPins(staged))
		}
		defer closeMaps(maps)
		if err = populate(maps); err == nil {
			err = os.Rename(staged, pin)
		}
		if err != nil {
			return errors.Join(err, detachPins(staged))
		}
		return nil
	}
	maps, err := openXDP(index, pin, object)
	if err == nil {
		defer closeMaps(maps)
		return populate(maps)
	}
	if !errors.Is(err, errChangeXDP) {
		return err
	}
	maps, err = openXDP(index, staged, object)
	if err != nil {
		return errors.Join(err, detachPins(staged))
	}
	defer closeMaps(maps)
	if err = populate(maps); err == nil {
		err = unix.Renameat2(unix.AT_FDCWD, staged, unix.AT_FDCWD, pin, unix.RENAME_EXCHANGE)
	}
	// Before the exchange this is the failed candidate. After it, the old link.
	return errors.Join(err, detachPins(staged))
}
