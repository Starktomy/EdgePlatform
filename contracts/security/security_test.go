package security

import (
	"crypto/ed25519"
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func TestEnvelopeAndPrecedence(t *testing.T) {
	now := time.Unix(200000, 0)
	machine := "01010101010101010101010101010101"
	key := SigningKey(make([]byte, 32))
	pub := key.Public().(ed25519.PublicKey)
	ip := netip.MustParseAddr("::ffff:192.0.2.2")
	rule := Rule{ID: machine, Action: "deny", Services: []string{"cdn", "proxy"}, Source: "192.0.2.0/24", Expires: 200060}
	allow := Rule{ID: "02020202020202020202020202020202", Action: "exempt", Services: []string{"host"}, Source: "192.0.2.2/32", Expires: 200120}
	plan := Plan{1, machine, now.Unix(), 5, []Rule{allow, rule}}
	data, _ := json.Marshal(plan)
	env := Envelope{data, ed25519.Sign(key, data)}
	if _, err := env.Verify(pub, machine, 5, now); err != nil {
		t.Fatal(err)
	}
	if plan.Decision("cdn", ip, 200000) != "deny" || plan.Decision("ssh", ip, 200000) != "exempt" || plan.Decision("proxy", ip, 200060) != "exempt" || plan.Decision("ssh", ip, 200120) != "" {
		t.Fatal("scope or expiry")
	}
	for _, v := range []struct {
		m string
		r uint64
		n time.Time
	}{{allow.ID, 0, now}, {machine, 6, now}, {machine, 1, now.Add(91 * time.Second)}} {
		if _, err := env.Verify(pub, v.m, v.r, v.n); err == nil {
			t.Fatal("accepted wrong machine, revision or clock")
		}
	}
	env.Data[0] ^= 1
	if _, err := env.Verify(pub, machine, 0, now); err == nil {
		t.Fatal("tampered plan")
	}
	for _, source := range []string{"127.0.0.1/32", "::ffff:c000:202/128", "192.0.2.2/24", "fe80::/128", "0.0.0.0/0", "192.0.2.2/32 log"} {
		rule.Source = source
		if rule.Valid() {
			t.Fatal(source)
		}
	}
}
