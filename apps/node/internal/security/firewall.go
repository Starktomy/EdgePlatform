package security

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strings"

	sec "edge.local/platform/contracts/security"
)

type Listener struct {
	Service    string     `json:"service"`
	Address    netip.Addr `json:"address"`
	Protocol   string     `json:"protocol"`
	Port       uint16     `json:"port"`
	Rate       uint32     `json:"rate"`
	SourceRate uint32     `json:"source_rate"`
	XDP        bool       `json:"xdp"`
}
type Config struct {
	Machine      string         `json:"machine"`
	PublicKey    string         `json:"public_key"`
	Journal      bool           `json:"journal"`
	AutomaticSSH bool           `json:"automatic_ssh"`
	Firewall     bool           `json:"firewall"`
	Listeners    []Listener     `json:"listeners"`
	Rescue       []netip.Prefix `json:"rescue"`
	ProtectedTCP []uint16       `json:"protected_tcp"`
	ProtectedUDP []uint16       `json:"protected_udp"`
	Interface    string         `json:"interface"`
	Mode         string         `json:"xdp"`
}

func (c Config) rescue(ip netip.Addr) bool {
	for _, p := range c.Rescue {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func (c Config) protected(proto string, port uint16) bool {
	if proto == "tcp" {
		return port == 179 || slices.Contains(c.ProtectedTCP, port)
	}
	return slices.Contains([]uint16{3784, 3785, 4784, 51820}, port) || slices.Contains(c.ProtectedUDP, port)
}
func (c Config) validate() error {
	key, err := hex.DecodeString(c.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || !sec.ValidID(c.Machine) || len(c.Listeners) > 64 || len(c.Rescue) > 64 || len(c.ProtectedTCP)+len(c.ProtectedUDP) > 128 {
		return sec.ErrInvalid
	}
	if c.Mode != "" && c.Mode != "off" && c.Mode != "observe" && c.Mode != "enforce" {
		return sec.ErrInvalid
	}
	if c.AutomaticSSH && (!c.Journal || !c.Firewall) {
		return sec.ErrInvalid
	}
	for _, p := range c.Rescue {
		if !sec.ValidIP(p.Addr()) || p.Masked() != p || p.Bits() < p.Addr().BitLen()/2 {
			return sec.ErrInvalid
		}
	}
	ssh, xdp := false, false
	for i, l := range c.Listeners {
		if !sec.ValidIP(l.Address) || l.Port == 0 || l.Rate > 1000000 || l.SourceRate > l.Rate || (l.Protocol != "tcp" && l.Protocol != "udp") || c.protected(l.Protocol, l.Port) || !slices.Contains([]string{"ssh", "cdn", "proxy"}, l.Service) {
			return sec.ErrInvalid
		}
		if l.Service == "ssh" {
			if l.Protocol != "tcp" || l.XDP {
				return sec.ErrInvalid
			}
			if c.Firewall && !slices.ContainsFunc(c.Rescue, func(p netip.Prefix) bool {
				return p.Addr().BitLen() == l.Address.BitLen()
			}) {
				return sec.ErrInvalid
			}
			ssh = true
		}
		if l.XDP {
			if l.Port != 443 && !(l.Protocol == "tcp" && l.Port == 80) {
				return sec.ErrInvalid
			}
			xdp = true
		}
		for _, other := range c.Listeners[:i] {
			if l.Address == other.Address && l.Port == other.Port && l.Protocol == other.Protocol {
				return sec.ErrInvalid
			}
		}
	}
	if c.Firewall && !ssh {
		return sec.ErrInvalid
	}
	if (c.Mode == "observe" || c.Mode == "enforce") && (!c.Firewall || !xdp || c.Interface == "" || len(c.Interface) > 15) {
		return sec.ErrInvalid
	}
	return nil
}

func localAddress(iface *net.Interface, ip netip.Addr) bool {
	var addrs []net.Addr
	if iface != nil {
		addrs, _ = iface.Addrs()
	} else {
		addrs, _ = net.InterfaceAddrs()
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

const table = "edge_node_guard_v1"

// nft 1.0.6 lacks "destroy table". Unlike create, add succeeds when the
// table exists. Both commands and any replacement run in one transaction.
const removeTable = "add table inet " + table + "\ndelete table inet " + table + "\n"

func family(ip netip.Addr) string {
	if ip.Is4() {
		return "ip"
	}
	return "ip6"
}
func target(l Listener) string {
	return fmt.Sprintf("%s daddr %s %s dport %d", family(l.Address), l.Address, l.Protocol, l.Port)
}

// Every set has a kernel TTL. Only Edge's local INPUT chain is touched.
// A verdict of return here still traverses the host's other base chains.
func (s *State) rules(c Config, now int64) string {
	var out, chain strings.Builder
	out.WriteString(removeTable + "table inet " + table + " {\n")
	chain.WriteString("chain inbound { type filter hook input priority -5; policy accept;\niifname \"lo\" return\nct state established,related return\nmeta l4proto != { tcp, udp } return\n")
	for _, port := range append([]uint16{179}, c.ProtectedTCP...) {
		fmt.Fprintf(&chain, "tcp dport %d return\n", port)
	}
	for _, port := range append([]uint16{3784, 3785, 4784, 51820}, c.ProtectedUDP...) {
		fmt.Fprintf(&chain, "udp dport %d return\n", port)
	}
	for _, l := range c.Listeners {
		if l.Service == "ssh" {
			for _, p := range c.Rescue {
				if p.Addr().BitLen() == l.Address.BitLen() {
					fmt.Fprintf(&chain, "%s %s saddr %s return\n", target(l), family(l.Address), p)
				}
			}
		}
	}
	// Group prefixes by service and address family. Give each prefix its own
	// timeout set, so overlapping bans expire independently without merging.
	n := 0
	emit := func(source netip.Prefix, end int64, services []string, verdict string) {
		if end <= now {
			return
		}
		fam, kind := family(source.Addr()), "ipv4_addr"
		if fam == "ip6" {
			kind = "ipv6_addr"
		}
		name := fmt.Sprintf("entry%d", n)
		n++
		fmt.Fprintf(&out, "set %s { type %s; flags interval,timeout; size 4; elements = { %s timeout %ds }; }\n", name, kind, source, end-now)
		if slices.Contains(services, "host") {
			fmt.Fprintf(&chain, "%s saddr @%s counter %s\n", fam, name, verdict)
			return
		}
		for _, l := range c.Listeners {
			if family(l.Address) == fam && slices.Contains(services, l.Service) {
				fmt.Fprintf(&chain, "%s %s saddr @%s counter %s\n", target(l), fam, name, verdict)
			}
		}
	}
	for _, r := range s.Plan.Rules {
		if r.Action == "deny" {
			emit(netip.MustParsePrefix(r.Source), r.Expires, r.Services, "drop")
		}
	}
	var keys []string
	for k := range s.Bans {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var v4Bans, v6Bans []string
	for _, k := range keys {
		if s.Bans[k] <= now {
			continue
		}
		ip := netip.MustParseAddr(k)
		if s.Plan.Decision("ssh", ip, now) != "exempt" && !c.rescue(ip) {
			elem := fmt.Sprintf("%s timeout %ds", ip, s.Bans[k]-now)
			if ip.Is4() {
				v4Bans = append(v4Bans, elem)
			} else {
				v6Bans = append(v6Bans, elem)
			}
		}
	}
	emitBanSet := func(name, kind, fam string, elems []string) {
		if len(elems) == 0 {
			return
		}
		fmt.Fprintf(&out, "set %s { type %s; flags timeout; size 512; elements = { %s }; }\n", name, kind, strings.Join(elems, ", "))
		for _, l := range c.Listeners {
			if l.Service == "ssh" && family(l.Address) == fam {
				fmt.Fprintf(&chain, "%s %s saddr @%s counter drop\n", target(l), fam, name)
			}
		}
	}
	emitBanSet("ssh_bans_v4", "ipv4_addr", "ip", v4Bans)
	emitBanSet("ssh_bans_v6", "ipv6_addr", "ip6", v6Bans)
	for _, l := range c.Listeners {
		if l.Rate > 0 {
			fmt.Fprintf(&chain, "%s ct state new limit rate over %d/second burst %d packets counter drop\n", target(l), l.Rate, l.Rate)
		}
	}
	// Exemptions skip only the per-source budget. Explicit denies and total
	// capacity ceilings above still apply, even to a narrower exemption.
	for _, r := range s.Plan.Rules {
		if r.Action == "exempt" {
			emit(netip.MustParsePrefix(r.Source), r.Expires, r.Services, "return")
		}
	}
	for i, l := range c.Listeners {
		if l.SourceRate > 0 {
			fmt.Fprintf(&chain, "%s ct state new meter source%d size 4096 { %s saddr timeout 60s limit rate over %d/second burst %d packets } counter drop\n", target(l), i, family(l.Address), l.SourceRate, l.SourceRate)
		}
		fmt.Fprintf(&chain, "%s return\n", target(l))
	}
	if c.Journal {
		chain.WriteString("ct state new tcp flags & (fin | syn | rst | ack) == syn limit rate 20/second burst 40 packets log prefix \"EDGE_PROBE \"\n")
		chain.WriteString("ct state new meta l4proto udp limit rate 20/second burst 40 packets log prefix \"EDGE_PROBE \"\n")
	}
	return out.String() + chain.String() + "}\n}\n"
}
func nft(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	return cmd.Run()
}
func (s *State) firewall(ctx context.Context, c Config, now int64, restore bool) error {
	for _, l := range c.Listeners {
		if !localAddress(nil, l.Address) {
			return sec.ErrInvalid
		}
	}
	// Hash stable absolute times, so polls do not reset token buckets.
	canonical := *s
	canonical.Plan.Rules = slices.DeleteFunc(slices.Clone(s.Plan.Rules), func(r sec.Rule) bool { return r.Expires <= now })
	key := sha256.Sum256([]byte(canonical.rules(c, 0)))
	digest := hex.EncodeToString(key[:])
	// Force a rebuild on startup without forgetting an installed table.
	// A failed restore must keep its fingerprint for a later withdrawal.
	if !restore && digest == s.Fingerprint {
		if exec.CommandContext(ctx, "/usr/sbin/nft", "list", "chain", "inet", table, "inbound").Run() == nil {
			return nil
		}
	}
	if err := nft(ctx, s.rules(c, now)); err != nil {
		return err
	}
	s.Fingerprint = digest
	return nil
}
