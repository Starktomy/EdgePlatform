package security

import (
	"net/netip"
	"strconv"
)

const File = "security-filter.json"
const Ack = "security-filter.ack"

// Workers receive just their own effective denied sources. No SSH exemption,
// audit text, journal entry, public key or other service configuration is sent.
type Filter struct {
	Machine  string   `json:"machine"`
	Revision uint64   `json:"revision,string"`
	Sources  []Denied `json:"sources"`
}
type Denied struct {
	Source  string `json:"source"`
	Expires int64  `json:"expires"`
}

func (f Filter) Acknowledgement() string { return f.Machine + "/" + strconv.FormatUint(f.Revision, 10) }
func (f Filter) Valid() bool {
	if !ValidID(f.Machine) || f.Revision == 0 || len(f.Sources) > MaxRules {
		return false
	}
	for _, s := range f.Sources {
		prefix, err := netip.ParsePrefix(s.Source)
		if err != nil || !ValidIP(prefix.Addr()) || prefix.Masked() != prefix || s.Expires <= 0 {
			return false
		}
	}
	return true
}
