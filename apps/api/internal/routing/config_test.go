package routing

import (
	"errors"
	"reflect"
	"testing"
)

func TestNormalizeRoutingAdvancedFeatures(t *testing.T) {
	cfg := routingConfig()
	cfg.ECMP = true
	cfg.RPKIEnabled = true
	cfg.RPKIServers = []string{"192.0.2.20:3323", "192.0.2.10:3323", "192.0.2.20:3323"}
	normalized, summary, _, err := normalizeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !normalized.ECMP || normalized.ECMPMaxPaths != 8 || !summary.RPKIEnabled ||
		!reflect.DeepEqual(normalized.RPKIServers, []string{"192.0.2.10:3323", "192.0.2.20:3323"}) {
		t.Fatalf("normalized = %+v, summary = %+v", normalized, summary)
	}
	cfg.ECMPMaxPaths = 4

	for _, mutate := range []func(*Config){
		func(c *Config) { c.ECMPMaxPaths = 17 },
		func(c *Config) { c.ECMP = false },
		func(c *Config) { c.RPKIServers = []string{"rpki.example.net:3323"} },
		func(c *Config) { c.RPKIServers = nil },
		func(c *Config) { c.BGPEnabled = false; c.Peers = nil; c.ECMPMaxPaths = 0 },
	} {
		invalid := cfg
		invalid.RPKIServers = append([]string(nil), cfg.RPKIServers...)
		mutate(&invalid)
		if _, _, _, err := normalizeConfig(invalid); !errors.Is(err, ErrInvalid) {
			t.Fatalf("configuration was accepted: %+v", invalid)
		}
	}
}
