// Package security defines the versioned, data-only host protection protocol.
package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"slices"
	"time"
)

const (
	MaxRules  = 256
	MaxEvents = 64
	MaxTTL    = 7 * 24 * 3600
)

var ErrInvalid = errors.New("invalid security payload")

type Rule struct {
	ID       string   `json:"id"`
	Action   string   `json:"action"`
	Services []string `json:"services"`
	Source   string   `json:"source"`
	Expires  int64    `json:"expires"`
}
type Plan struct {
	Version  int    `json:"version"`
	Machine  string `json:"machine"`
	Issued   int64  `json:"issued"`
	Revision uint64 `json:"revision,string"`
	Rules    []Rule `json:"rules"`
}
type Envelope struct {
	Data      []byte `json:"data"`
	Signature []byte `json:"signature"`
}
type Event struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Time   int64  `json:"time"`
	Count  int    `json:"count"`
	Action string `json:"action"`
	Until  int64  `json:"until,omitempty"`
}
type Report struct {
	Version  int     `json:"version"`
	Revision uint64  `json:"revision,string"`
	Firewall string  `json:"firewall"`
	XDP      string  `json:"xdp"`
	Journal  string  `json:"journal"`
	CDN      string  `json:"cdn"`
	Proxy    string  `json:"proxy"`
	Dropped  uint64  `json:"dropped,string"`
	Observed uint64  `json:"observed,string"`
	Lost     uint64  `json:"lost,string"`
	Events   []Event `json:"events,omitempty"`
}

func Decode(data []byte, dst any) error {
	if len(data) > 128*1024 {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}
func ValidID(id string) bool {
	val, err := hex.DecodeString(id)
	return err == nil && len(val) == 16 && hex.EncodeToString(val) == id
}
func ValidIP(ip netip.Addr) bool {
	return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.Is4In6()
}
func (r Rule) Valid() bool {
	p, err := netip.ParsePrefix(r.Source)
	if err != nil || p.Masked().String() != r.Source || !ValidIP(p.Addr()) || p.Bits() < p.Addr().BitLen()/2 || !ValidID(r.ID) || (r.Action != "deny" && r.Action != "exempt") || len(r.Services) == 0 || len(r.Services) > 3 || r.Expires <= 0 {
		return false
	}
	for i, s := range r.Services {
		if slices.Contains(r.Services[:i], s) || s != "cdn" && s != "proxy" && s != "ssh" && (s != "host" || len(r.Services) != 1) {
			return false
		}
	}
	return true
}
func (r Rule) Applies(service string) bool {
	return slices.Contains(r.Services, service) || slices.Contains(r.Services, "host")
}
func (p Plan) Decision(service string, source netip.Addr, now int64) string {
	decision := ""
	for _, r := range p.Rules {
		if now >= r.Expires || !r.Applies(service) {
			continue
		}
		prefix, err := netip.ParsePrefix(r.Source)
		if err == nil && prefix.Contains(source.Unmap()) {
			if r.Action == "deny" {
				return "deny"
			}
			decision = r.Action
		}
	}
	return decision
}

// Domain separation keeps the control cluster signing key independent of
// subscription and routing secrets. Only its public part leaves EdgeAPI.
func SigningKey(secret []byte) ed25519.PrivateKey {
	if len(secret) < 32 {
		return nil
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("edge-platform/security/plan/v1"))
	return ed25519.NewKeyFromSeed(h.Sum(nil))
}

func (e Envelope) Verify(pub ed25519.PublicKey, machine string, minRevision uint64, now time.Time) (Plan, error) {
	var p Plan
	if len(pub) != ed25519.PublicKeySize || len(e.Data) > 65536 || !ed25519.Verify(pub, e.Data, e.Signature) || Decode(e.Data, &p) != nil || p.Version != 1 || !ValidID(machine) || machine != p.Machine || p.Revision == 0 || p.Revision < minRevision || len(p.Rules) > MaxRules || p.Issued > now.Unix()+10 || p.Issued < now.Unix()-90 {
		return Plan{}, ErrInvalid
	}
	for _, r := range p.Rules {
		if !r.Valid() || r.Expires > p.Issued+MaxTTL || r.Expires <= p.Issued {
			return Plan{}, ErrInvalid
		}
	}
	return p, nil
}
func (r Report) Valid(now time.Time) bool {
	if r.Version != 1 || len(r.Events) > MaxEvents {
		return false
	}
	for _, v := range []string{r.Firewall, r.XDP, r.Journal, r.CDN, r.Proxy} {
		if !slices.Contains([]string{"off", "ready", "observe", "error", "partial", "pending"}, v) {
			return false
		}
	}
	for _, e := range r.Events {
		ip, err := netip.ParseAddr(e.Source)
		if err != nil || !ValidIP(ip) || ip.String() != e.Source || !ValidID(e.ID) || e.Count <= 0 || e.Count > 65535 || e.Time < now.Unix()-259200 || e.Time > now.Unix()+30 || (e.Kind != "ssh_failure" && e.Kind != "port_probe") {
			return false
		}
		if e.Action == "limit" {
			if e.Kind != "ssh_failure" || e.Until <= e.Time || e.Until > e.Time+600 {
				return false
			}
		} else if e.Action != "record" || e.Until != 0 {
			return false
		}
	}
	return true
}
