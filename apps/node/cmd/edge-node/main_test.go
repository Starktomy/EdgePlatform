package main

import (
	"strings"
	"testing"
)

func TestCommandRejectsIncompleteFlags(t *testing.T) {
	for _, args := range [][]string{nil, {"run"}, {"enroll", "--state", "/tmp"}, {"renew", "--token", "secret"}, {"deploy", "--state", "unknown"}, {"run", "--state", "dir", "secret"}} {
		if err := command(t.Context(), args); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid arguments accepted or echoed")
		}
	}
}
