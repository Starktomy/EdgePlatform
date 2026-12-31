package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/platformsettings"
)

func TestManagedControlLifecycle(t *testing.T) {
	db := rotationDatabase(t)
	ctx := t.Context()
	key := randomKey()
	actor := randomKey()[:16]
	digest := secretDigest(key)
	if _, err := db.ExecContext(ctx, `INSERT INTO platform_key_versions (id,purpose,revision,digest,state,created_at,activated_at)
 VALUES(?,'control',1,?,'active',UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, actor, digest[:]); err != nil {
		t.Fatal(err)
	}
	store, err := platformsettings.New(db, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	root := makeTestCA(t, "device CA", 1)
	pair := tls.Certificate{Certificate: [][]byte{root.certDER}, PrivateKey: root.key, Leaf: root.cert}
	ca := &caBundle{Active: root.cert, Pair: pair}
	installer, err := filepath.Abs("../../../../deploy/install-node-alpine.sh")
	if err != nil {
		t.Fatal(err)
	}
	replica := func() *managedControl {
		m, err := newManagedControl(store, ca, "", installer)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.reload(ctx); err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, b := replica(), replica()
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	rpc, err := newControlServer(db, pair, roots, tls.Certificate{}, actor, nil, key, a)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = rpc.Serve(listener) }()
	defer rpc.Stop()
	handshake := func(name string, ok bool) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{
			RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
		})
		if conn != nil {
			_ = conn.Close()
		}
		if (err == nil) != ok {
			t.Fatalf("handshake %q success=%v, err=%v", name, ok, err)
		}
	}
	const old = "first.example.test"
	const next = "second.example.test"
	handshake(old, false)
	if _, err = a.Save(ctx, actor, 0, old, false); err != nil {
		t.Fatal(err)
	}
	handshake(old, true)
	handshake(next, false)
	if _, err = b.Save(ctx, actor, 0, next, false); !errors.Is(err, platformsettings.ErrRevision) || b.active.Load() != nil {
		t.Fatal("losing replica published an uncommitted snapshot")
	}
	if err = b.reload(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(b.endpoints()[0], old+":7443") || bytes.Equal(b.active.Load().cert.Leaf.Raw, a.active.Load().cert.Leaf.Raw) {
		t.Fatal("replicas should use distinct serving keys for the same domain")
	}
	if _, err = a.Save(ctx, actor, 1, next, false); err != nil {
		t.Fatal(err)
	}
	handshake(old, true)
	script := a.AlpineInstaller(a.Current())
	if !strings.Contains(script, `DEFAULT_ENDPOINTS="second.example.test:7443"`) || !strings.Contains(script, "BEGIN CERTIFICATE") || strings.Contains(script, "PRIVATE KEY-----") || !strings.Contains(script, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.certDER}))) {
		t.Fatal("Alpine installer has incorrect control identity")
	}
	handshake(next, true)
	if end := a.endpoints(); len(end) != 1 || end[0] != next+":7443" {
		t.Fatal("advertised old control name")
	}
	if _, err = b.Save(ctx, actor, 1, "stale.example.test", false); !errors.Is(err, platformsettings.ErrRevision) {
		t.Fatal("stale revision accepted")
	}
	if err = b.reload(ctx); err != nil || b.Current() != a.Current() {
		t.Fatal("second replica did not update")
	}
	if _, err = b.Save(ctx, actor, 2, next, true); err != nil {
		t.Fatal(err)
	}
	if err = a.reload(ctx); err != nil {
		t.Fatal(err)
	}
	handshake(old, false)
	handshake(next, true)
	if restarted := replica(); restarted.Current() != b.Current() || restarted.Current().Previous != "" {
		t.Fatal("restart lost domain or restored a retired name")
	}
}

func TestManagedControlConfig(t *testing.T) {
	c := controlConfig{Managed: true, listenerConfig: listenerConfig{Listen: "0.0.0.0:7443"}}
	if err := c.validateManaged(); err != nil {
		t.Fatal(err)
	}
	c.CertFile = "/tmp/static"
	if c.validateManaged() == nil {
		t.Fatal("accepted static TLS material in managed mode")
	}
	c.CertFile = ""
	c.Endpoints = []string{"other.example.test:7443"}
	if c.validateManaged() == nil {
		t.Fatal("accepted static endpoints in managed mode")
	}
}
