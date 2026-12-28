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
		value string
		valid bool
	}{
		{"", false}, {"bad", false}, {key, true},
	} {
		t.Setenv("EDGE_CONTROL_SECRET", tc.value)
		got, err := controlSecret()
		if tc.valid != (err == nil) || tc.valid && !bytes.Equal(got, raw) {
			t.Fatal("unexpected key configuration result")
		}
	}
}
