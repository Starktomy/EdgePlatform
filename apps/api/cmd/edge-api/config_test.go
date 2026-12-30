package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"net/netip"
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

func TestProxyClusterBinding(t *testing.T) {
	plain := false
	web := siteConfig{TLS: &plain, TrustedProxyIPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	c := serviceConfig{Portal: web, Console: web, ClusterID: strings.Repeat("0a", 32)}
	id, err := c.proxyClusterID()
	if err != nil {
		t.Fatal(err)
	}
	r := replica{clusterID: id}
	c.ClusterID = strings.Repeat("12", 32)
	other, err := c.proxyClusterID()
	if err != nil || bytes.Equal(r.clusterDigest(), other) {
		t.Fatal("independent proxy installations share a writer identity")
	}
	for _, bad := range []string{"", "short", strings.Repeat("00", 32)} {
		c.ClusterID = bad
		if _, err := c.proxyClusterID(); err == nil {
			t.Fatal("invalid cluster ID accepted")
		}
	}
	c.ClusterID = strings.Repeat("0a", 32)
	c.Console.Origin = "https://staff.example.test"
	if _, err := c.proxyClusterID(); err == nil {
		t.Fatal("mixed origin modes accepted")
	}
}

func TestDatabaseLocalPlainTLS(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(secret, []byte("secret-pw\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"mariadb:3306", "172.18.0.2:3306", "127.0.0.1:3306", "[::1]:3306"} {
		c := databaseConfig{User: "edge", Name: "edgeplatform", PasswordFile: secret, Address: host, TLS: "local-plain"}
		cfg, err := c.options()
		if err != nil || cfg.TLS != nil || cfg.TLSConfig != "false" {
			t.Fatalf("expected local-plain for %s, got cfg=%v err=%v", host, cfg, err)
		}
	}
	for _, bad := range []databaseConfig{
		{User: "edge", Name: "edgeplatform", PasswordFile: secret, Address: "db.example.com:3306", TLS: "local-plain"},
		{User: "edge", Name: "edgeplatform", PasswordFile: secret, Address: "93.184.216.34:3306", TLS: "local-plain"},
		{User: "edge", Name: "edgeplatform", PasswordFile: secret, Address: "mariadb:3306", TLS: "local-plain", CAFile: secret},
		{User: "edge", Name: "edgeplatform", PasswordFile: secret, Address: "mariadb:3306", TLS: "skip-verify"},
	} {
		if _, err := bad.options(); err == nil {
			t.Fatalf("expected error for %+v", bad)
		}
	}
}
