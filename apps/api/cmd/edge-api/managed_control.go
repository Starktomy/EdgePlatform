package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
)

// A replica owns its short-lived TLS key. Only the domain settings and the
// existing machine CA are shared. Handshakes never wait on database I/O.
type managedControl struct {
	store           *platformsettings.Service
	ca              *caBundle
	nodeInstaller   string
	alpineInstaller string
	mu              sync.Mutex
	active          atomic.Pointer[controlSnapshot]
}

type controlSnapshot struct {
	config platformsettings.ControlDomain
	cert   tls.Certificate
}

func (c controlConfig) validateManaged() error {
	addr, err := netip.ParseAddrPort(c.Listen)
	if err != nil || addr.Port() != 7443 || addr.Addr().Zone() != "" || addr.Addr().IsMulticast() ||
		c.CertFile != "" || c.KeyFile != "" || len(c.Endpoints) != 0 {
		return errors.New("managed control requires port 7443 without configured certificates or endpoints")
	}
	return nil
}

func loadInstallerTemplate(path, fallback string, ca *caBundle) (string, error) {
	if path == "" && fallback != "" {
		if info, err := os.Stat(fallback); err == nil && info.Mode().IsRegular() {
			path = fallback
		}
	}
	if path == "" {
		return "", nil
	}
	raw, err := readRegularFile(path, 128<<10)
	if err != nil {
		return "", err
	}
	script := string(raw)
	hasShell := strings.Contains(script, `DEFAULT_ENDPOINTS=""`) && strings.Contains(script, `__EDGE_CA_PLACEHOLDER__`)
	hasPython := strings.Count(script, `DEFAULT_CA = ""`) == 1 && strings.Count(script, `DEFAULT_ENDPOINTS = ""`) == 1
	if (!hasShell && !hasPython) || strings.Contains(script, "PRIVATE KEY-----") {
		return "", errors.New("invalid node installer template")
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Active.Raw}))
	if hasShell {
		return strings.Replace(script, `__EDGE_CA_PLACEHOLDER__`, strings.TrimSpace(pemText), 1), nil
	}
	public, _ := json.Marshal(pemText)
	return strings.Replace(script, `DEFAULT_CA = ""`, "DEFAULT_CA = "+string(public), 1), nil
}

func newManagedControl(store *platformsettings.Service, ca *caBundle, nodeInstallerPath, alpineInstallerPath string) (*managedControl, error) {
	m := &managedControl{store: store, ca: ca}
	var err error
	m.nodeInstaller, err = loadInstallerTemplate(nodeInstallerPath, "/opt/edge-api/current/install-node.sh", ca)
	if err != nil {
		return nil, err
	}
	m.alpineInstaller, err = loadInstallerTemplate(alpineInstallerPath, "/opt/edge-api/current/install-node-alpine.sh", ca)
	if err != nil {
		return nil, err
	}
	return m, nil
}

func renderInstallerTemplate(template string, cfg platformsettings.ControlDomain) string {
	if cfg.Domain == "" {
		return ""
	}
	return renderInstallerEndpoints(template, cfg.Endpoints())
}

func renderInstallerEndpoints(template string, endpoints []string) string {
	if template == "" || len(endpoints) == 0 {
		return ""
	}
	// Only canonical host:port values may be inserted in the shell template.
	for _, address := range endpoints {
		if _, err := endpointHost(address); err != nil {
			return ""
		}
	}
	endpoint, _ := json.Marshal(strings.Join(endpoints, ","))
	if strings.Contains(template, `DEFAULT_ENDPOINTS=""`) {
		return strings.Replace(template, `DEFAULT_ENDPOINTS=""`, "DEFAULT_ENDPOINTS="+string(endpoint), 1)
	}
	return strings.Replace(template, `DEFAULT_ENDPOINTS = ""`, "DEFAULT_ENDPOINTS = "+string(endpoint), 1)
}

// PublicCA returns the active public machine CA certificate PEM, never private keys.
func (m *managedControl) PublicCA() string {
	if m.ca == nil || m.ca.Active == nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.ca.Active.Raw}))
}

// NodeInstaller never contains enrollment tokens or issuer keys.
func (m *managedControl) NodeInstaller(cfg platformsettings.ControlDomain) string {
	if rendered := renderInstallerTemplate(m.nodeInstaller, cfg); rendered != "" {
		return rendered
	}
	return renderInstallerTemplate(m.alpineInstaller, cfg)
}

// AlpineInstaller never contains enrollment tokens or issuer keys.
func (m *managedControl) AlpineInstaller(cfg platformsettings.ControlDomain) string {
	return renderInstallerTemplate(m.alpineInstaller, cfg)
}

func (m *managedControl) Current() platformsettings.ControlDomain {
	if snapshot := m.active.Load(); snapshot != nil {
		return snapshot.config
	}
	return platformsettings.ControlDomain{}
}

func (m *managedControl) endpoints() []string { return m.Current().Endpoints() }

func (m *managedControl) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := m.active.Load()
	if s == nil || !time.Now().Before(s.cert.Leaf.NotAfter) || hello.ServerName == "" ||
		(!strings.EqualFold(hello.ServerName, s.config.Domain) && !strings.EqualFold(hello.ServerName, s.config.Previous)) {
		return nil, errors.New("control domain unavailable")
	}
	return &s.cert, nil
}

func (m *managedControl) issue(config platformsettings.ControlDomain, now time.Time) (*controlSnapshot, error) {
	issuer := m.ca.Active
	if now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) {
		return nil, errors.New("machine CA outside validity period")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "EdgePlatform Control"},
		DNSNames:  []string{config.Domain},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if config.Previous != "" {
		tmpl.DNSNames = append(tmpl.DNSNames, config.Previous)
	}
	if tmpl.NotAfter.After(issuer.NotAfter) {
		tmpl.NotAfter = issuer.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, m.ca.Pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: config.Domain, CurrentTime: now}); err != nil {
		return nil, err
	}
	return &controlSnapshot{config: config, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}, nil
}

func (m *managedControl) reload(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	config, err := m.store.ControlDomain(ctx)
	if err != nil {
		return err
	}
	current := m.active.Load()
	now := time.Now()
	if current != nil {
		if config.Revision < current.config.Revision || (config.Revision == current.config.Revision && config != current.config) {
			return errors.New("control settings revision regressed")
		}
		expires := current.cert.Leaf.NotAfter
		if config == current.config && (expires.After(now.Add(7*24*time.Hour)) || !expires.Before(m.ca.Active.NotAfter)) {
			return nil
		}
	}
	if config.Domain == "" {
		return nil
	}
	snapshot, err := m.issue(config, now)
	if err != nil {
		return err
	}
	m.active.Store(snapshot)
	return nil
}

// Publish the complete TLS and endpoint snapshot only after a successful
// compare-and-swap. Keep established gRPC streams alive across DNS changes.
func (m *managedControl) Save(ctx context.Context, actor []byte, expected uint64, domain string, retire bool) (platformsettings.ControlDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.Current()
	if current.Revision != expected {
		return current, platformsettings.ErrRevision
	}
	next, err := current.Next(domain, retire)
	if err != nil {
		return current, err
	}
	candidate, err := m.issue(next, time.Now())
	if err != nil {
		return current, err
	}
	if err = m.store.SaveControlDomain(ctx, actor, next); err != nil {
		return current, err
	}
	m.active.Store(candidate)
	return next, nil
}
