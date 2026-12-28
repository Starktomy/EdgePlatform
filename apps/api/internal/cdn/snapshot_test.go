package cdn

import (
	"bytes"
	"strings"
	"testing"
)

func TestSnapshotDigestCapturesDeployableConfiguration(t *testing.T) {
	origins := []Origin{
		{Scheme: "http", Host: "192.0.2.10", HostHeader: "origin.example", Port: 8080, Weight: 1},
		{Scheme: "https", Host: "192.0.2.11", HostHeader: "origin.example", Port: 8443, Weight: 2, TLSName: "origin.example"},
	}
	reversed := []Origin{origins[1], origins[0]}
	bindings := []wafBindingRef{{PolicyID: strings.Repeat("a", 32), Priority: 10, Mode: "enforce"}}
	base := snapshotDigest("production", true, []string{"b.example", "a.example"}, origins, bindings)
	same := snapshotDigest("production", true, []string{"a.example", "b.example"}, reversed, bindings)
	if base != same {
		t.Fatal("equivalent snapshot ordering changed digest")
	}
	for name, changed := range map[string][32]byte{
		"label":   snapshotDigest("staging", true, []string{"a.example", "b.example"}, origins, bindings),
		"enabled": snapshotDigest("production", false, []string{"a.example", "b.example"}, origins, bindings),
		"hosts":   snapshotDigest("production", true, []string{"a.example"}, origins, bindings),
		"origin":  snapshotDigest("production", true, []string{"a.example", "b.example"}, origins[:1], bindings),
		"waf": snapshotDigest("production", true, []string{"a.example", "b.example"}, origins,
			[]wafBindingRef{{PolicyID: strings.Repeat("b", 32), Priority: 10, Mode: "enforce"}}),
	} {
		if changed == base {
			t.Errorf("%s change did not affect snapshot digest", name)
		}
	}
}

func TestVersionMetadataRoundTripAndLegacyFallback(t *testing.T) {
	digest := snapshotDigest("production", true, []string{"a.example"}, nil, nil)
	metadata := versionMetadata{Label: "production", Enabled: true, Hosts: []string{"b.example", "a.example"}}
	encoded := encodeVersionConfig(digest, metadata)
	decoded, known := decodeVersionConfig(encoded, versionMetadata{})
	if !known || decoded.Label != metadata.Label || !decoded.Enabled ||
		!bytes.Equal([]byte(strings.Join(decoded.Hosts, ",")), []byte("a.example,b.example")) {
		t.Fatalf("decoded metadata = %+v known=%v", decoded, known)
	}
	legacy := []byte("cdn-config:" + strings.Repeat("a", 64))
	if decoded, known = decodeVersionConfig(legacy, versionMetadata{Enabled: false}); known || decoded.Enabled {
		t.Fatalf("legacy fallback = %+v known=%v", decoded, known)
	}
	// Oversized labels or host lists degrade to the enabled bit rather than
	// overflowing the existing VARBINARY(512) config_ref column.
	large := versionMetadata{Label: strings.Repeat("界", 200), Enabled: true, Hosts: []string{strings.Repeat("a", 250) + ".example"}}
	encoded = encodeVersionConfig(digest, large)
	if len(encoded) > 512 {
		t.Fatalf("encoded metadata length = %d", len(encoded))
	}
	if decoded, known = decodeVersionConfig(encoded, versionMetadata{}); !known || !decoded.Enabled {
		t.Fatalf("large metadata = %+v known=%v", decoded, known)
	}
}
