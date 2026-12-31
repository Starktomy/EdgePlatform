package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
	for _, bad := range []string{"127.0.0.1:443", "10.0.0.1:80", "169.254.169.254:80", "[fd00::1]:443",
		"192.0.2.1:443", "100.64.0.1:80", "[2001:db8::1]:443", "93.184.216.34:0"} {
		if err := validatePublicOriginAddr(bad); err == nil {
			t.Fatalf("private/reserved origin accepted: %s", bad)
		}
	}
}

func TestCDNBindBeforeEnrollment(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	address := tcp.Addr().String()
	args := []string{"enroll", "--state", t.TempDir(), "--endpoints", "unused", "--ca", "unused",
		"--token-file", "unused", "--cdn-listen", address}
	if err := command(t.Context(), args); err == nil || !strings.Contains(err.Error(), "CDN TCP") {
		t.Fatalf("occupied TCP listener not detected before enrollment: %v", err)
	}
	if err := tcp.Close(); err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := checkCDNListen(address, false); err != nil {
		t.Fatal(err)
	}
	if err := command(t.Context(), append(args, "--http3")); err == nil || !strings.Contains(err.Error(), "HTTP/3 UDP") {
		t.Fatalf("occupied UDP listener not detected before enrollment: %v", err)
	}
}

func TestEnrollAccessAfterDroppingPrivileges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setuid requires root")
	}
	root, err := os.MkdirTemp("/tmp", "edge-grant-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	if err := os.Chmod(root, 0711); err != nil {
		t.Fatal(err)
	}
	work, parent := filepath.Join(root, "work"), filepath.Join(root, "etc")
	release, stage := filepath.Join(work, "release"), filepath.Join(parent, "config")
	for _, dir := range []string{stage, release} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	const id = 65534
	bin, ca, token := filepath.Join(release, "edge-node"), filepath.Join(stage, "ca"), filepath.Join(work, "token")
	if err := os.WriteFile(bin, []byte(`#!/bin/sh
test -r "$1" && test ! -w "$1" && test -r "$2" && test ! -w "$0" && test ! -w "$3"
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := grantEnrollAccess(work, parent, stage, release, id); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateOwned(ca, []byte("CA"), 0, id, 0640); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateOwned(token, []byte("token"), id, id, 0400); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, ca, token, stage)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: id, Gid: id}}
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
}

func TestWildcardListenAndAllowOriginValidation(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:443", "[::]:443", "[::ffff:0.0.0.0]:443"} {
		if _, err := normalizeAddrPort(addr); err == nil {
			t.Fatalf("accepted unspecified allow-origin %s", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:443", "[::]:443", "127.0.0.1:18443", "127.0.0.1:18443,[::1]:18443"} {
		if _, err := normalizeCDNListen(addr); err != nil {
			t.Fatalf("rejected valid CDN listen %s: %v", addr, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:0", "[::ffff:0.0.0.0]:443", "224.0.0.1:443",
		"0.0.0.0:443,[::1]:443", "127.0.0.1:443,127.0.0.1:443", "127.0.0.1:443,[::1]:8443"} {
		if _, err := normalizeCDNListen(bad); err == nil {
			t.Fatalf("accepted invalid CDN listen %s", bad)
		}
	}
}

func TestInstallRequiresBothAutoUpdateInputs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("install requires root")
	}
	for _, flag := range []string{"--auto-update-key", "--auto-update-url", "--auto-update-channel", "--auto-update-min-serial"} {
		args := []string{"--archive", "unused", "--version", "v1", "--endpoints", "unused", "--root", t.TempDir(),
			"--archive-sha256", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", flag, "1"}
		if err := runInstall(t.Context(), args); err == nil || err.Error() != "invalid auto-update arguments" {
			t.Fatalf("accepted incomplete auto-update inputs for %s: %v", flag, err)
		}
	}
}
