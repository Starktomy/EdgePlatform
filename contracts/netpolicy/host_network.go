package netpolicy

import (
	"net/netip"
	"regexp"
	"strings"

	artifact "edge.local/platform/contracts/gen/artifact/v1"
)

const HostCapability = "host_network_v1"
const PublicKeyFeature = "wg_public_"

var interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}$`)
var groupName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)

// ValidateHostAddress is shared by both sides of the signed manifest.
// Acceptance of this shape alone never grants a prefix.
func ValidateHostAddress(a *artifact.HostAddress) bool {
	if a == nil || len(a.AuthorizationId) != 16 || a.ProbePort > 65535 || a.AnycastGroup != "" && !groupName.MatchString(a.AnycastGroup) {
		return false
	}
	ip, err := netip.ParseAddr(a.Address)
	if err != nil || !PublicIP(ip) || ip.String() != a.Address {
		return false
	}
	prefix, err := netip.ParsePrefix(a.Prefix)
	if err != nil || prefix.Bits() == 0 || prefix.String() != a.Prefix || prefix != prefix.Masked() || !prefix.Contains(ip) {
		return false
	}
	device := interfaceName.MatchString(a.Device) && !strings.HasPrefix(a.Device, "edgewg") && !strings.HasPrefix(a.Device, "ega") && !strings.HasPrefix(a.Device, "egs") && a.Device != "edgevip0"
	if a.Mode == "forward" {
		hop, err := netip.ParseAddr(a.NextHop)
		return err == nil && ServiceIP(hop) && hop.BitLen() == ip.BitLen() && hop.String() == a.NextHop && device && a.Device != "lo" &&
			len(a.BackendMachineId) == 16 && a.MaskBits == 0 && a.ProbePort != 0
	}
	if a.NextHop != "" || len(a.BackendMachineId) != 0 {
		return false
	}
	switch a.Mode {
	case "dummy":
		return a.Device == "" && a.MaskBits == 0
	case "existing":
		return a.Device == "" && a.MaskBits == 0
	case "interface":
		return device && a.MaskBits >= uint32(prefix.Bits()) && a.MaskBits <= uint32(ip.BitLen()) &&
			(a.Device != "lo" || a.MaskBits == uint32(ip.BitLen()))
	default:
		return false
	}
}

// ServiceIP is limited to one private host, never an Internet or metadata route.
func ServiceIP(ip netip.Addr) bool {
	return ip.IsPrivate() && ip.Zone() == "" && !ip.Is4In6() && ip != netip.MustParseAddr("fd00:ec2::254")
}
