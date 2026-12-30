package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestValidatePublicCertPEMAndToken(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := validatePublicCertPEM(certPEM); err != nil {
		t.Fatalf("valid cert rejected: %v", err)
	}
	if err := validatePublicCertPEM(append(certPEM, []byte("-----BEGIN PRIVATE KEY-----\n")...)); err == nil {
		t.Fatal("private key accepted")
	}
	if err := validatePublicCertPEM([]byte("not-pem")); err == nil {
		t.Fatal("invalid PEM accepted")
	}

	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	tok := []byte(base64.RawURLEncoding.EncodeToString(raw) + "\n")
	if got, err := validateEnrollmentToken(tok); err != nil || len(got) != 43 {
		t.Fatalf("valid token rejected: %v", err)
	}
	if _, err := validateEnrollmentToken([]byte("short-token")); err == nil {
		t.Fatal("short token accepted")
	}
}

func TestValidatePublicOriginAddr(t *testing.T) {
	if err := validatePublicOriginAddr("93.184.216.34:443"); err != nil {
		t.Fatalf("public origin rejected: %v", err)
	}
	for _, bad := range []string{"127.0.0.1:443", "10.0.0.1:80", "169.254.169.254:80", "[fd00::1]:443"} {
		if err := validatePublicOriginAddr(bad); err == nil {
			t.Fatalf("private/reserved origin accepted: %s", bad)
		}
	}
}
