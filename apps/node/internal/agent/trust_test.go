package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeAgentCA(t *testing.T, name string) ([]byte, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(random(32))
	now := time.Now().Truncate(time.Second)
	template := &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	check(t, err)
	cert, err := x509.ParseCertificate(der)
	check(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert, key
}

func TestTrustBundleOverlap(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	bundlePath := filepath.Join(t.TempDir(), "ca-bundle.pem")
	newCA, _, _ := makeAgentCA(t, "new CA")
	oldCA, err := os.ReadFile(a.caPath)
	check(t, err)
	check(t, os.WriteFile(bundlePath, append(bytes.Clone(newCA), oldCA...), 0600))
	check(t, Trust(a.dir, bundlePath))
	state, err := openStore(a.dir, false)
	check(t, err)
	if !bytes.Equal(state.CA, append(bytes.Clone(newCA), oldCA...)) {
		state.dir.Close()
		t.Fatal("trust bundle was not persisted atomically")
	}
	state.dir.Close()

	onlyNew := filepath.Join(t.TempDir(), "new-only.pem")
	check(t, os.WriteFile(onlyNew, newCA, 0600))
	if err := Trust(a.dir, onlyNew); err == nil {
		t.Fatal("bundle that invalidates the current node certificate accepted")
	}
	state, err = openStore(a.dir, false)
	check(t, err)
	defer state.dir.Close()
	if !bytes.Equal(state.CA, append(bytes.Clone(newCA), oldCA...)) {
		t.Fatal("rejected trust update changed state")
	}
}
