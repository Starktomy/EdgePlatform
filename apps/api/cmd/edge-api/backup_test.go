package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestClientDefaultsQuoteValuesAndVerifyIPv6(t *testing.T) {
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr = "tcp", "[2001:db8::17]:3307"
	cfg.TLS = &tls.Config{ServerName: "2001:db8::17", MinVersion: tls.VersionTLS12}
	cfg.User, cfg.Passwd = "edge #1", " #\\\"secret\t "
	var out strings.Builder
	if err := writeClientDefaults(&out, cfg, "/etc/edge #1/ca.pem"); err != nil {
		t.Fatal(err)
	}
	want := "[client]\nuser=\"edge #1\"\npassword=\" #\\\\\\\"secret\\t \"\nprotocol=tcp\nssl\nssl-verify-server-cert\nhost=\"2001:db8::17\"\nport=\"3307\"\nssl-ca=\"/etc/edge #1/ca.pem\"\n"
	if out.String() != want {
		t.Fatalf("unexpected options: %q", out.String())
	}
	cfg.TLS = nil
	if err := writeClientDefaults(io.Discard, cfg, ""); err == nil {
		t.Fatal("accepted insecure TCP settings")
	}
	cfg.Net, cfg.Addr = "unix", "/tmp/test.sock\n[client]"
	if err := writeClientDefaults(io.Discard, cfg, ""); err == nil {
		t.Fatal("accepted a second option group")
	}
}

func TestVerifiedSnapshotUsesOnlyCheckedBytes(t *testing.T) {
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	path := filepath.Join(temp, "input.sql")
	content := bytes.Repeat([]byte("INSERT INTO t VALUES (1);\n"), 180000)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%X", sha256.Sum256(content))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := verifiedSnapshot(ctx, path, want); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled snapshot: %v", err)
	}
	snapshot, err := verifiedSnapshot(t.Context(), path, want)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if _, err = os.Stat(snapshot.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("snapshot remained accessible by name")
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, snapshot); err != nil || fmt.Sprintf("%X", h.Sum(nil)) != want {
		t.Fatal("input modification changed the verified SQL")
	}
}
