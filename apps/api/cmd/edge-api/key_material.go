package main

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"edge.local/platform/apps/api/internal/privatefile"
)

type keyPurpose string

const (
	purposeWeb       keyPurpose = "web"
	purposeControl   keyPurpose = "control"
	purposeMachineCA keyPurpose = "machine_ca"
)

var keyPurposes = [...]keyPurpose{purposeWeb, purposeControl, purposeMachineCA}

func parseKeyPurpose(value string) (keyPurpose, error) {
	for _, purpose := range keyPurposes {
		if string(purpose) == value {
			return purpose, nil
		}
	}
	return "", errors.New("purpose must be web, control or machine_ca")
}

// keyFiles are the private or public material paths from the service
// configuration. A staged candidate is stored beside each active file with a
// .next suffix.
type keyFiles struct {
	web, control string
	caCert       string
	caKey        string
}

func (c serviceConfig) keyFiles() keyFiles {
	return keyFiles{
		web: c.WebSecretFile, control: c.ControlSecretFile,
		caCert: c.Control.CAFile, caKey: c.Control.CAKeyFile,
	}
}

func (f keyFiles) activePath(purpose keyPurpose) (string, error) {
	switch purpose {
	case purposeWeb:
		return f.web, nil
	case purposeControl:
		return f.control, nil
	case purposeMachineCA:
		return f.caCert, nil
	default:
		return "", errors.New("unknown key purpose")
	}
}

func (f keyFiles) stagedPath(purpose keyPurpose) (string, error) {
	path, err := f.activePath(purpose)
	if err != nil {
		return "", err
	}
	return path + ".next", nil
}

func (f keyFiles) validate() error {
	for _, path := range []string{f.web, f.control, f.caCert, f.caKey} {
		if !filepath.IsAbs(path) {
			return errors.New("platform key paths must be absolute")
		}
	}
	return nil
}

func secretDigest(key []byte) [32]byte {
	return sha256.Sum256(key)
}

// caBundle is an overlapping machine trust bundle. Active is the certificate
// matching the private key and is the only certificate used to sign newly
// issued machine credentials. Certificates retains every valid CA in the
// configured bundle so retiring verification material can remain available.
type caBundle struct {
	Active       *x509.Certificate
	Pair         tls.Certificate
	Certificates []*x509.Certificate
	byDigest     map[[32]byte]*x509.Certificate
}

func (b *caBundle) activeDigest() [32]byte {
	return sha256.Sum256(b.Active.Raw)
}

func readRegularFile(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("file path must be absolute")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return nil, errors.New("file is empty or exceeds its size limit")
	}
	return raw, nil
}

func parseCACertificates(raw []byte) ([]*x509.Certificate, error) {
	remaining := raw
	seen := make(map[[32]byte]bool)
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("machine CA bundle contains an unexpected PEM block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("machine CA bundle contains an invalid CA certificate")
		}
		digest := sha256.Sum256(cert.Raw)
		if seen[digest] {
			return nil, errors.New("machine CA bundle contains a duplicate certificate")
		}
		seen[digest] = true
		certs = append(certs, cert)
	}
	if strings.TrimSpace(string(remaining)) != "" || len(certs) == 0 || len(certs) > 16 {
		return nil, errors.New("machine CA bundle must contain 1 to 16 PEM CA certificates")
	}
	return certs, nil
}

func singlePrivateKey(raw []byte) ([]byte, error) {
	block, rest := pem.Decode(raw)
	if block == nil || !strings.Contains(block.Type, "PRIVATE KEY") || len(block.Headers) != 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("expected one PEM private key")
	}
	return pem.EncodeToMemory(block), nil
}

func loadCABundle(certPath, keyPath string, now time.Time) (*caBundle, error) {
	rawCerts, err := readRegularFile(certPath, 128<<10)
	if err != nil {
		return nil, fmt.Errorf("read machine CA bundle: %w", err)
	}
	certs, err := parseCACertificates(rawCerts)
	if err != nil {
		return nil, err
	}
	rawKey, err := privatefile.Read(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read machine CA key: %w", err)
	}
	defer clear(rawKey)
	keyPEM, err := singlePrivateKey(rawKey)
	if err != nil {
		return nil, err
	}
	bundle := &caBundle{Certificates: certs, byDigest: make(map[[32]byte]*x509.Certificate, len(certs))}
	matches := 0
	for _, cert := range certs {
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		pair, pairErr := tls.X509KeyPair(certPEM, keyPEM)
		if pairErr != nil {
			continue
		}
		leaf, parseErr := x509.ParseCertificate(pair.Certificate[0])
		if parseErr != nil || !leaf.Equal(cert) {
			continue
		}
		if _, ok := pair.PrivateKey.(crypto.Signer); !ok {
			continue
		}
		pair.Leaf = leaf
		bundle.Pair, bundle.Active = pair, leaf
		matches++
	}
	if matches != 1 {
		return nil, errors.New("machine CA private key must match exactly one certificate in the bundle")
	}
	if now.Before(bundle.Active.NotBefore) || !now.Before(bundle.Active.NotAfter) {
		return nil, errors.New("active machine CA certificate is inactive or expired")
	}
	for _, cert := range certs {
		bundle.byDigest[sha256.Sum256(cert.Raw)] = cert
	}
	return bundle, nil
}

func trustDigest(digests [][32]byte) [32]byte {
	unique := make(map[[32]byte]struct{}, len(digests))
	for _, digest := range digests {
		unique[digest] = struct{}{}
	}
	ordered := make([][32]byte, 0, len(unique))
	for digest := range unique {
		ordered = append(ordered, digest)
	}
	slices.SortFunc(ordered, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	h.Write([]byte("edge-api/machine-ca-trust/v1\x00"))
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], uint32(len(ordered)))
	h.Write(count[:])
	for _, digest := range ordered {
		h.Write(digest[:])
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// trustFor constructs the verification pool for the explicitly allowed active
// and retiring CA digests. Extra certificates in bundle must already be known
// historical CAs, so a retired certificate can remain on disk without being
// trusted again.
func (b *caBundle) trustFor(allowed map[[32]byte]bool, required [][32]byte, now time.Time) (*x509.CertPool, [32]byte, error) {
	for digest := range b.byDigest {
		if !allowed[digest] {
			return nil, [32]byte{}, errors.New("machine CA bundle contains an untracked CA certificate")
		}
	}
	pool := x509.NewCertPool()
	for _, digest := range required {
		cert, ok := b.byDigest[digest]
		if !ok {
			return nil, [32]byte{}, errors.New("machine CA bundle omits required verification material")
		}
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return nil, [32]byte{}, errors.New("required machine CA certificate is inactive or expired")
		}
		pool.AddCert(cert)
	}
	if len(required) == 0 {
		return nil, [32]byte{}, errors.New("machine CA trust set is empty")
	}
	return pool, trustDigest(required), nil
}

func validateSecretPair(web, control []byte) error {
	if len(web) < 32 || len(control) < 32 {
		return errors.New("platform secret must contain at least 32 bytes")
	}
	if bytes.Equal(web, control) {
		return errors.New("web and control keys must be independent")
	}
	return nil
}

// loadedKeySet is the material selected from disk for one replica generation.
type loadedKeySet struct {
	Web, Control             []byte
	WebDigest, ControlDigest [32]byte
	CA                       *caBundle
}

func (s *loadedKeySet) clearSecrets() {
	clear(s.Web)
	clear(s.Control)
}

func loadActiveKeySet(files keyFiles, now time.Time) (*loadedKeySet, error) {
	if err := files.validate(); err != nil {
		return nil, err
	}
	web, err := keyFile(files.web)
	if err != nil {
		return nil, fmt.Errorf("web key: %w", err)
	}
	control, err := keyFile(files.control)
	if err != nil {
		clear(web)
		return nil, fmt.Errorf("control key: %w", err)
	}
	if err = validateSecretPair(web, control); err != nil {
		clear(web)
		clear(control)
		return nil, err
	}
	ca, err := loadCABundle(files.caCert, files.caKey, now)
	if err != nil {
		clear(web)
		clear(control)
		return nil, err
	}
	return &loadedKeySet{Web: web, Control: control, WebDigest: secretDigest(web), ControlDigest: secretDigest(control), CA: ca}, nil
}

func loadStagedSecret(path string) ([]byte, [32]byte, error) {
	key, err := keyFile(path)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("staged secret: %w", err)
	}
	return key, secretDigest(key), nil
}

func fileExistsRegularNoSymlink(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, errors.New("expected a regular non-symlink file")
	}
	return true, nil
}
