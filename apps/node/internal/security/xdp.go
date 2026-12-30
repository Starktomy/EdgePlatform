package security

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	sec "edge.local/platform/contracts/security"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// The helper has exactly one private BPF link. The link keeps the program
// and its maps alive while both the helper and EdgeNode are stopped.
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
type xdpDeny struct{ Generation, End uint64 }
type xdpPolicy struct {
	Generation, End  uint64
	Action, Reserved uint32
}
type xdpCounts struct{ Observed, Dropped uint64 }

func openXDP(index int, pin, object string) (map[string]*ebpf.Map, error) {
	l, err := link.LoadPinnedLink(pin, nil)
	if errors.Is(err, os.ErrNotExist) {
		if !trusted(object) {
			return nil, sec.ErrInvalid
		}
		spec, err := ebpf.LoadCollectionSpec(object)
		if err != nil {
			return nil, err
		}
		col, err := ebpf.NewCollection(spec)
		if err != nil {
			return nil, err
		}
		defer col.Close()
		prog := col.Programs["edge_filter"]
		if prog == nil {
			return nil, sec.ErrInvalid
		}
		// BPF_LINK_CREATE fails if another program owns the interface. Never
		// detach an existing netlink or BPF attachment to make room.
		l, err = link.AttachXDP(link.XDPOptions{Program: prog, Interface: index, Flags: link.XDPGenericMode})
		if err != nil {
			return nil, err
		}
		if err = l.Pin(pin); err != nil {
			l.Close()
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	defer l.Close()
	info, err := l.Info()
	if err != nil || info.XDP() == nil || int(info.XDP().Ifindex) != index {
		return nil, sec.ErrInvalid
	}
	prog, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return nil, err
	}
	defer prog.Close()
	pi, err := prog.Info()
	if err != nil || pi.Name != "edge_filter" {
		return nil, sec.ErrInvalid
	}
	ids, ok := pi.MapIDs()
	if !ok {
		return nil, sec.ErrInvalid
	}
	maps := map[string]*ebpf.Map{}
	for _, id := range ids {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			closeMaps(maps)
			return nil, err
		}
		meta, err := m.Info()
		if err != nil {
			m.Close()
			closeMaps(maps)
			return nil, err
		}
		maps[meta.Name] = m
	}
	for _, name := range []string{"edge_listeners", "edge_denies", "edge_counts"} {
		if maps[name] == nil {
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
func detach(pin string) error {
	l, err := link.LoadPinnedLink(pin, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer l.Close()
	return l.Unpin()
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
	maps, err := openXDP(iface.Index, pin, object)
	if err != nil {
		return err
	}
	defer closeMaps(maps)
	targets, sources := maps["edge_listeners"], maps["edge_denies"]
	if err = removeOld(targets, listeners); err != nil {
		return err
	}
	if err = removeOld(sources, denies); err != nil {
		return err
	}
	for k, v := range denies {
		if err = sources.Put(k, v); err != nil {
			return err
		}
	}
	for k, v := range listeners {
		if err = targets.Put(k, v); err != nil {
			return err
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
}
