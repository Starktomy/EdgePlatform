package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "api.json")
	for _, body := range []string{
		`{"database":{"name":"alpha","name":"beta"}}`,
		`{"control":{"endpoints":[],"Endpoints":[]}}`,
		`{"database":null}`,
		`{"sandbox":true}`,
		`{"control":{"bad":true}}`,
		`{"control":{}}{}`,
		`{"database":{"password":"secret"}}`,
		strings.Repeat(" ", 65536) + "{}",
	} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(file); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("bad config handling: %v", err)
		}
	}
	if err := os.WriteFile(file, []byte(`{"control":{"listen":"[::1]:443","endpoints":["one.example:443","two.example:443"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := readConfig(file)
	if err != nil || c.Control.Listen != "[::1]:443" || len(c.Control.Endpoints) != 2 {
		t.Fatal("valid control configuration rejected", err)
	}
}

func TestAdvertisedAddresses(t *testing.T) {
	for _, origin := range []string{"http://example.org", "https://example.org/", "https://portal.example:443", "https://portal.example:0", "https://example.org?", "https://portal.example:", "https://foo@portal.example", "https://[example.org]", "https://portal.example#fragment", "https://0.0.0.0", "https://[::]", "https://UPPER.example", "https://host..invalid"} {
		if _, err := originHost(origin); err == nil {
			t.Errorf("accepted %s", origin)
		}
	}
	for _, origin := range []string{"https://[::1]", "https://localhost:12345", "https://console.example.net"} {
		if _, err := originHost(origin); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{":443", "[::]:443", "host:0", "127.0.0.1:65536", "https://example:443", "example:0443", "[ff02::1]:443", "host.name.:443"} {
		if _, err := endpointHost(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDatabaseOptions(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(secret, []byte(" testing \r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := databaseConfig{User: "edge", Name: "edge_test", Socket: "/run/test.sock"}
	if cfg, err := c.options(); err != nil || cfg.Net != "unix" || !cfg.RejectReadOnly {
		t.Fatal("socket", err)
	}
	c.Address = "writer.example:3306"
	if _, err := c.options(); err == nil {
		t.Fatal("accepted both transports")
	}
	c.Socket = ""
	if _, err := c.options(); err == nil {
		t.Fatal("missing TCP credentials")
	}
	c.PasswordFile = secret
	cfg, err := c.options()
	if err != nil || cfg.Net != "tcp" || cfg.Passwd != " testing " || cfg.TLS == nil || cfg.TLS.ServerName != "writer.example" || cfg.TLS.InsecureSkipVerify ||
		cfg.TLS.MinVersion < tls.VersionTLS12 {
		t.Fatal("TCP TLS configuration", err)
	}
	c.CAFile = secret
	if _, err := c.options(); err == nil {
		t.Fatal("invalid CA file")
	}
}

func TestPersistentReplicaKeys(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "key")
	for _, data := range []string{"bad", strings.Repeat("a", 42), base64.URLEncoding.EncodeToString(randomKey())} {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := keyFile(file); err == nil {
			t.Error("accepted invalid key")
		}
	}
	key := randomKey()
	if err := os.WriteFile(file, []byte(base64.RawURLEncoding.EncodeToString(key)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if actual, err := keyFile(file); err != nil || !bytes.Equal(actual, key) {
		t.Fatal("failed to read key")
	}
	config := serviceConfig{ControlSecretFile: file, WebSecretFile: file,
		Control: controlConfig{CAFile: filepath.Join(dir, "ca.pem"), CAKeyFile: filepath.Join(dir, "ca.key")}}
	if _, err := loadActiveKeySet(config.keyFiles(), time.Now()); err == nil || !strings.Contains(err.Error(), "independent") {
		t.Fatal("identical service keys accepted")
	}
	r := replica{sites: [2]site{{origin: "https://portal.example"}, {origin: "https://console.example"}}}
	a := r.clusterDigest()
	r.endpoints = []string{"a.example:443"}
	r.webKey = randomKey()
	r.controlKey = randomKey()
	r.ca = tls.Certificate{Certificate: [][]byte{randomKey()}}
	if !bytes.Equal(a, r.clusterDigest()) {
		t.Error("changing rotated material or listener broke origin binding")
	}
	r.sites[0].origin = "https://other.example"
	if bytes.Equal(a, r.clusterDigest()) {
		t.Error("changed public origin accepted")
	}
}

func TestDomainEnvironment(t *testing.T) {
	t.Setenv("EDGE_PORTAL_DOMAIN", "Portal.example.test")
	t.Setenv("EDGE_CONSOLE_DOMAIN", "console.example.test")
	t.Setenv("EDGE_CONTROL_DOMAIN", "control.example.test")
	file := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(file, []byte(`{"portal":{"listen":"127.0.0.1:8080"},"console":{"listen":"127.0.0.1:8081"},"control":{"listen":"0.0.0.0:7443"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfig(file)
	if err != nil || cfg.Portal.Origin != "https://portal.example.test" || cfg.Console.Origin != "https://console.example.test" ||
		len(cfg.Control.Endpoints) != 1 || cfg.Control.Endpoints[0] != "control.example.test:7443" {
		t.Fatalf("cannot configure domains from environment: %v", err)
	}
	cfg.Portal.Origin += ":8443"
	cfg.Control.Endpoints = []string{"backup.example.test:7443", "control.example.test:8443"}
	if err = cfg.applyDomainEnvironment(); err != nil || cfg.Portal.Origin != "https://portal.example.test:8443" || len(cfg.Control.Endpoints) != 2 {
		t.Fatalf("lost explicit ports or HA endpoints: %v", err)
	}
	for _, value := range []string{"other.example.test", "portal.example.test", "127.0.0.1", "control.example.test:7443", "https://control.example.test", "a..b", "control.example.test/"} {
		t.Setenv("EDGE_CONTROL_DOMAIN", value)
		if err = cfg.applyDomainEnvironment(); err == nil {
			t.Errorf("accepted invalid or unbound control domain %q", value)
		}
	}
	t.Setenv("EDGE_CONTROL_DOMAIN", "control.example.test")
	t.Setenv("EDGE_PORTAL_DOMAIN", "different.example.test")
	if err = cfg.applyDomainEnvironment(); err == nil {
		t.Fatal("silently replaced configured web origin")
	}
}

func TestDatabaseEndpointEnvironment(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "db.json")
	secret := filepath.Join(dir, "db-password")
	if err := os.WriteFile(secret, []byte("test-only"), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(extra string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(`{"database":{"name":"edge","user":"runner","password_file":"`+secret+`"`+extra+`}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("")
	t.Setenv("EDGE_DB_HOST", "MariaDB")
	t.Setenv("EDGE_DB_PORT", "")
	c, err := readConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := c.Database.options()
	if err != nil || cfg.Net != "tcp" || cfg.Addr != "mariadb:3306" || cfg.TLS == nil ||
		cfg.TLS.ServerName != "mariadb" || cfg.TLS.InsecureSkipVerify {
		t.Fatalf("expected verified TCP database connection: %v", err)
	}
	t.Setenv("EDGE_DB_HOST", "2001:db8::1")
	t.Setenv("EDGE_DB_PORT", "3307")
	if c, err = readConfig(file); err != nil || c.Database.Address != "[2001:db8::1]:3307" {
		t.Fatal("incorrect IPv6 database address")
	}
	t.Setenv("EDGE_DB_PORT", "65536")
	c, err = readConfig(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Database.options(); err == nil {
		t.Fatal("invalid database port accepted")
	}
	write(`,"socket":"/run/mysqld/mysqld.sock"`)
	if c, err = readConfig(file); err != nil || c.Database.Address != "" {
		t.Fatal("environment overrode an explicit database socket")
	}
	write(`,"address":"writer.example.net:3310"`)
	if c, err = readConfig(file); err != nil || c.Database.Address != "writer.example.net:3310" {
		t.Fatal("environment overrode an explicit database address")
	}
}
