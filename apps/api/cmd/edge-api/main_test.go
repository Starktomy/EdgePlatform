package main

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestControlSecretSharedAcrossProcesses(t *testing.T) {
	raw := bytes.Repeat([]byte{42}, 32)
	key := base64.RawURLEncoding.EncodeToString(raw)
	for _, tc := range []struct {
		current, legacy string
		valid           bool
	}{
		{"", "", false}, {"bad", "", false}, {key, "", true}, {"", key, true}, {key, key, true}, {key, "bad", false},
	} {
		t.Setenv("EDGE_CONTROL_SECRET", tc.current)
		t.Setenv("EDGE_SUBSCRIPTION_SECRET", tc.legacy)
		got, err := controlSecret()
		if tc.valid != (err == nil) || tc.valid && !bytes.Equal(got, raw) {
			t.Fatal("unexpected key configuration result")
		}
	}
}
