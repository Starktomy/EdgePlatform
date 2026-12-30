package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"edge.local/platform/apps/api/internal/challengemail"
	"edge.local/platform/apps/api/internal/privatefile"
	"edge.local/platform/apps/api/internal/strictjson"
	"github.com/go-sql-driver/mysql"
)

// Production configuration has no development toggles. All sensitive values
// come from files, including when the process runs under a service manager.
type serviceConfig struct {
	Database          databaseConfig       `json:"database"`
	Portal            siteConfig           `json:"portal"`
	Console           siteConfig           `json:"console"`
	Control           controlConfig        `json:"control"`
	ControlSecretFile string               `json:"control_secret_file"`
	WebSecretFile     string               `json:"web_secret_file"`
	SMTP              challengemail.Config `json:"smtp"`
}
type databaseConfig struct {
	Name         string `json:"name"`
	User         string `json:"user"`
	PasswordFile string `json:"password_file"`
	Socket       string `json:"socket"`
	Address      string `json:"address"`
	CAFile       string `json:"ca_file"`
}

type listenerConfig struct {
	Listen   string `json:"listen"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}
type siteConfig struct {
	listenerConfig
	Origin          string       `json:"origin"`
	StaticDir       string       `json:"static_dir"`
	TrustedProxyIPs []netip.Addr `json:"trusted_proxy_ips"`
	// TLS controls the private listener only. The public origin remains HTTPS
	// because browsers must use secure cookies and same-origin requests. A nil
	// value keeps the historical HTTPS default for existing configurations.
	TLS *bool `json:"tls"`
}
type controlConfig struct {
	listenerConfig
	CAFile    string   `json:"ca_file"`
	CAKeyFile string   `json:"ca_key_file"`
	Endpoints []string `json:"endpoints"`
}

func readConfig(path string) (serviceConfig, error) {
	var c serviceConfig
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(b) > 65536 {
		return c, errors.New("invalid configuration size")
	}
	if err := strictjson.Decode(b, &c); err != nil {
		return serviceConfig{}, err
	}
	// The 1Panel runtime and the one-shot migrator share this TCP endpoint.
	// Explicit socket and address configurations are never overridden.
	if c.Database.Socket == "" && c.Database.Address == "" {
		if host := strings.ToLower(strings.TrimSpace(os.Getenv("EDGE_DB_HOST"))); host != "" {
			port := os.Getenv("EDGE_DB_PORT")
			if port == "" {
				port = "3306"
			}
			c.Database.Address = net.JoinHostPort(host, port)
		}
	}
	if c.Portal.Listen != "" || c.Console.Listen != "" {
		if err = c.applyDomainEnvironment(); err != nil {
			return serviceConfig{}, err
		}
	}
	return c, nil
}

// Only the three public names may come from the deployment environment.
// Preserve explicit ports, certificate bindings and multi-replica endpoints.
func (c *serviceConfig) applyDomainEnvironment() error {
	var names [3]string
	for i, key := range []string{"EDGE_PORTAL_DOMAIN", "EDGE_CONSOLE_DOMAIN", "EDGE_CONTROL_DOMAIN"} {
		name := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if name == "" {
			continue
		}
		if !validHost(name) || !strings.Contains(name, ".") || strings.Trim(name, "0123456789.") == "" || strings.Contains(name, ":") {
			return fmt.Errorf("%s must be a DNS name without scheme, port or path", key)
		}
		names[i] = name
	}
	if names == ([3]string{}) {
		return nil
	}
	for i, site := range []*siteConfig{&c.Portal, &c.Console} {
		if site.Origin == "" && names[i] != "" {
			site.Origin = "https://" + names[i]
		}
		host, err := originHost(site.Origin)
		if err != nil || names[i] != "" && names[i] != host {
			return errors.New("web domain environment does not match the configured HTTPS origins")
		}
		names[i] = host
	}
	if names[0] == names[1] || names[2] == names[0] || names[2] == names[1] {
		return errors.New("portal, console and control domains must be distinct")
	}
	if names[2] != "" {
		if len(c.Control.Endpoints) == 0 {
			c.Control.Endpoints = []string{net.JoinHostPort(names[2], "7443")}
		}
		for _, endpoint := range c.Control.Endpoints {
			if host, err := endpointHost(endpoint); err == nil && host == names[2] {
				return nil
			}
		}
		return errors.New("EDGE_CONTROL_DOMAIN does not match an advertised control endpoint")
	}
	return nil
}

func passwordFile(path string) (string, error) {
	raw, err := privatefile.Read(path)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	value := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("invalid password file")
	}
	return value, nil
}

func keyFile(path string) ([]byte, error) {
	raw, err := privatefile.Read(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	s := strings.TrimSpace(string(raw))
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) < 32 || strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("expected a private unpadded base64url key containing at least 32 bytes")
	}
	return b, nil
}

func validHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return !addr.IsUnspecified() && !addr.IsMulticast() && addr.Zone() == ""
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func endpointHost(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || !validHost(host) || n == 0 || net.JoinHostPort(host, strconv.Itoa(int(n))) != addr {
		return "", errors.New("invalid host:port address")
	}
	return host, nil
}

func (c databaseConfig) options() (*mysql.Config, error) {
	if !regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$").MatchString(c.Name) ||
		c.User == "" || strings.ContainsRune(c.User, 0) || (c.Address == "") == (c.Socket == "") {
		return nil, errors.New("provide a database name, user and exactly one socket or address")
	}
	cfg := mysql.NewConfig()
	cfg.DBName, cfg.User = c.Name, c.User
	cfg.RejectReadOnly = true
	if c.PasswordFile != "" {
		pwd, err := passwordFile(c.PasswordFile)
		if err != nil {
			return nil, fmt.Errorf("database password: %w", err)
		}
		cfg.Passwd = pwd
	}
	if c.Socket != "" {
		if !filepath.IsAbs(c.Socket) || c.CAFile != "" {
			return nil, errors.New("use an absolute MariaDB socket without TCP options")
		}
		cfg.Net, cfg.Addr = "unix", c.Socket
		return cfg, nil
	}
	host, err := endpointHost(c.Address)
	if err != nil || cfg.Passwd == "" {
		return nil, errors.New("TCP database connections require a valid address and password file")
	}
	cfg.Net, cfg.Addr = "tcp", c.Address
	cfg.TLS = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		if !filepath.IsAbs(c.CAFile) {
			return nil, errors.New("MariaDB CA bundle path must be absolute")
		}
		roots := x509.NewCertPool()
		raw, err := os.ReadFile(c.CAFile)
		if err != nil || !roots.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid MariaDB CA bundle")
		}
		cfg.TLS.RootCAs = roots
	}
	return cfg, nil
}

func (l listenerConfig) certificate() (tls.Certificate, error) {
	addr, err := netip.ParseAddrPort(l.Listen)
	if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().IsMulticast() ||
		!filepath.IsAbs(l.CertFile) || !filepath.IsAbs(l.KeyFile) {
		return tls.Certificate{}, errors.New("expected an IP:port listener and absolute certificate and key paths")
	}
	pair, err := loadCertificate(l.CertFile, l.KeyFile)
	if err != nil {
		return pair, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil || pair.Leaf.IsCA || time.Now().Before(pair.Leaf.NotBefore) || !time.Now().Before(pair.Leaf.NotAfter) {
		return pair, errors.New("invalid or expired serving certificate")
	}
	return pair, nil
}

func (c siteConfig) tlsEnabled() bool {
	return c.TLS == nil || *c.TLS
}

func (c siteConfig) certificate() (tls.Certificate, error) {
	if !c.tlsEnabled() {
		return tls.Certificate{}, nil
	}
	return c.listenerConfig.certificate()
}

func originHost(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || origin != "https://"+u.Host || !validHost(u.Hostname()) {
		return "", errors.New("origin must be an HTTPS origin with no path or credentials")
	}
	if u.Port() != "" {
		if _, err = endpointHost(u.Host); err != nil || u.Port() == "443" {
			return "", errors.New("non-canonical origin port")
		}
	} else if u.Host != strings.TrimSuffix(net.JoinHostPort(u.Hostname(), ""), ":") {
		return "", errors.New("invalid origin host")
	}
	return u.Hostname(), nil
}

func (c controlConfig) servingCertificate(roots *x509.CertPool) (tls.Certificate, error) {
	var serving tls.Certificate
	if !filepath.IsAbs(c.CAFile) || !filepath.IsAbs(c.CAKeyFile) || len(c.Endpoints) == 0 || len(c.Endpoints) > 32 {
		return serving, errors.New("provide a machine CA and 1 to 32 control endpoints")
	}
	if roots == nil {
		return serving, errors.New("machine CA trust bundle is required")
	}
	serving, err := c.listenerConfig.certificate()
	if err != nil {
		return serving, err
	}
	if _, err = serving.Leaf.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
		return serving, errors.New("control server certificate must be signed by a trusted device CA")
	}
	matched := false
	seen := map[string]bool{}
	for _, endpoint := range c.Endpoints {
		host, err := endpointHost(endpoint)
		if err != nil || seen[endpoint] {
			return serving, errors.New("invalid or repeated advertised endpoint")
		}
		seen[endpoint] = true
		if serving.Leaf.VerifyHostname(host) == nil {
			matched = true
		}
	}
	if !matched {
		return serving, errors.New("control certificate does not match any advertised endpoint")
	}
	return serving, nil
}
