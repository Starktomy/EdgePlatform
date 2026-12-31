package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseRouteGatewayV4(t *testing.T) {
	sample := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n" +
		"eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\n" +
		"eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n"
	gw, ok := parseRouteGatewayV4(sample)
	if !ok || gw != netip.MustParseAddr("172.17.0.1") {
		t.Fatalf("unexpected gateway: ok=%v gw=%v", ok, gw)
	}
}

func TestBootstrapDeploymentIdempotent(t *testing.T) {
	tmp := t.TempDir()
	apiDir := filepath.Join(tmp, "api")
	migrDir := filepath.Join(tmp, "migr")
	staticRoot := filepath.Join(tmp, "static")
	for _, site := range []string{"portal", "console"} {
		dir := filepath.Join(staticRoot, site)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(staticRoot, "install-node.sh"), []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("EDGE_DB_HOST", "mariadb")
	t.Setenv("EDGE_DB_PORT", "3306")
	t.Setenv("EDGE_DB_NAME", "edgeplatform")
	t.Setenv("EDGE_DB_USER", "edge_user")
	t.Setenv("EDGE_DB_PASSWORD", "pw-secret-123")
	t.Setenv("EDGE_DB_TLS", "local-plain")

	if err := bootstrapDeployment(apiDir, migrDir, staticRoot); err != nil {
		t.Fatal(err)
	}

	cfg, err := readConfig(filepath.Join(apiDir, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Control.Managed || cfg.Control.NodeInstaller == "" || cfg.Database.TLS != "local-plain" {
		t.Fatalf("unexpected bootstrapped config: %+v", cfg)
	}
	// Changing EDGE_DB_TLS later must take effect because server.json does not hardcode tls.
	t.Setenv("EDGE_DB_TLS", "required")
	cfgDynamic, err := readConfig(filepath.Join(apiDir, "server.json"))
	if err != nil || cfgDynamic.Database.TLS != "required" {
		t.Fatalf("expected runtime EDGE_DB_TLS override, got tls=%q err=%v", cfgDynamic.Database.TLS, err)
	}
	t.Setenv("EDGE_DB_TLS", "local-plain")
	if _, err := cfg.Database.options(); err != nil {
		t.Fatalf("database options failed: %v", err)
	}
	if _, err := cfg.prepareInitial(); err != nil {
		t.Fatalf("prepareInitial failed: %v", err)
	}
	mCfg, err := readConfig(filepath.Join(migrDir, "migrate.json"))
	if err != nil {
		t.Fatal(err)
	}
	if mCfg.Database.User != "edge_user" {
		t.Fatalf("expected single-user fallback, got %q", mCfg.Database.User)
	}

	firstID := cfg.ClusterID
	t.Setenv("EDGE_DB_PASSWORD", "different-password")
	if err := bootstrapDeployment(apiDir, migrDir, staticRoot); err != nil {
		t.Fatal(err)
	}
	cfg2, err := readConfig(filepath.Join(apiDir, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.ClusterID != firstID {
		t.Fatalf("bootstrap was not idempotent: %q != %q", cfg2.ClusterID, firstID)
	}
	pwBytes, err := os.ReadFile(filepath.Join(apiDir, "db-password"))
	if err != nil || string(pwBytes) != "different-password\n" {
		t.Fatalf("expected db-password sync, got %q err=%v", string(pwBytes), err)
	}
}

func TestMaintenanceDeadlineValidatedBeforeBootstrap(t *testing.T) {
	for _, operation := range []string{"migrate", "archive-cdn"} {
		args := []string{"--config", "unused", "--timeout", "0"}
		if operation == "migrate" {
			args = append(args, "--schema", "unused", "--bootstrap", "--api-dir", t.TempDir(), "--migrations-dir", t.TempDir())
		}
		if err := runServiceCommand(t.Context(), operation, args); err == nil || err.Error() != "database operation timeout must be positive" {
			t.Fatalf("%s with zero timeout: %v", operation, err)
		}
	}
}
