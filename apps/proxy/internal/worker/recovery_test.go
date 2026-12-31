package worker

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"google.golang.org/protobuf/proto"
)

func TestVMessTunnelSurvivesThreeLeaseExtensions(t *testing.T) {
	target, stop := sbEcho(t)
	defer stop()
	f := newFixture(t, target)
	w := f.open()
	serverPort, socksPort := sbFreePort(t), sbFreePort(t)
	const uuid = "11111111-1111-4111-8111-111111111111"
	plan := sbPlan(f, 1, 1, serverPort, uuid)
	plan.Inbounds[0].Protocol = "vmess"
	plan.Access.Upsert[0].GetProtocol().Protocol = "vmess"
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	_, stopClient := sbProtocolClient(t, socksPort, serverPort, "vmess", uuid)
	defer stopClient()
	tunnel, err := sbSocksDial(socksPort, mustPort(t, target))
	must(t, err)
	defer tunnel.Close()
	must(t, sbEchoRoundTrip(tunnel, "before"))

	for rev := uint64(2); rev <= 4; rev++ {
		plan.Access.Revision = rev
		plan.Access.ExpiresAtMs += 300000
		plan.Access.Upsert[0].ValidFromMs = time.Now().Add(-5 * time.Second).UnixMilli()
		plan.Access.Upsert[0].ValidUntilMs += 300000
		plan.Access.Grants[0].ValidUntilMs += 300000
		result := applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
		if len(result.Access.Changed) != 0 {
			t.Fatalf("lease %d interrupted a tunnel", rev)
		}
		must(t, sbEchoRoundTrip(tunnel, "after"))
	}
	plan.Access.Revision++
	plan.Access.Upsert = nil
	applySnapshot(t, w, f.request(plan), control.ResultState_VERIFIED)
	if sbEchoRoundTrip(tunnel, "revoked") == nil {
		t.Fatal("revocation retained tunnel")
	}
}

func TestGracefulShutdownPersistsPartialWrite(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w, err := Open(f.dir, f.target)
	must(t, err)
	p := f.plan(1, 1, hash(t, "local-test"))
	applySnapshot(t, w, f.request(p), control.ResultState_VERIFIED)
	a := w.config.users["test"]
	x, y := net.Pipe()
	defer y.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	meter := w.usage.counter(usageKeyForAccount(a))
	c := &connection{client: x, account: a, meter: meter, cancel: cancel, ctx: ctx}
	w.mu.Lock()
	w.connections[c] = struct{}{}
	w.mu.Unlock()
	writer := countingWriter{writer: x, quota: a.quota, counter: meter, ctx: ctx}
	done := make(chan int, 1)
	go func() { n, _ := writer.Write([]byte("abcd")); done <- n }()
	must(t, y.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 2)
	_, err = io.ReadFull(y, buf)
	must(t, err)
	dir := w.usage.dir
	w.usage.dir = filepath.Join(dir, "missing")
	if w.Shutdown() == nil {
		t.Fatal("lost final spool error")
	}
	w.usage.dir = dir
	must(t, w.Shutdown())
	must(t, w.Shutdown())
	n := <-done
	next, err := Open(f.dir, f.target)
	must(t, err)
	defer next.Close()
	pending, err := next.usage.pending()
	must(t, err)
	grant := p.Access.Grants[0]
	bal := next.quotas[[16]byte(grant.Id)].Remaining()
	if n != 2 || len(pending) != 1 || bal != grant.ReservedUnits-2 {
		t.Fatalf("n=%d pending=%d restored quota=%d", n, len(pending), bal)
	}
	var lines control.UsageLines
	must(t, proto.Unmarshal(pending[0].Payload, &lines))
	if len(lines.Lines) != 1 || lines.Lines[0].Quantity != 2 {
		t.Fatal("wrong final batch")
	}
}

func makeCert(t *testing.T, dir string) (string, string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	certDir := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	name := hex.EncodeToString(digest[:])
	certPath, keyPath := filepath.Join(certDir, name+".crt"), filepath.Join(certDir, name+".key")
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	files := []struct {
		path string
		data []byte
	}{
		{certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		{keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
	}
	for _, file := range files {
		if err := os.WriteFile(file.path, file.data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath, digest[:]
}

func TestMissingCertificateKeepsFencesAndAcceptsReplacement(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18892")
	w := f.open()
	path, _, ref := makeCert(t, f.dir)
	p := sbPlan(f, 2, 2, sbFreePort(t), "11111111-1111-4111-8111-111111111111")
	p.Inbounds[0].SecurityMode = "tls"
	p.Inbounds[0].SealedCertificateRef = ref
	applySnapshot(t, w, f.request(p), control.ResultState_VERIFIED)
	must(t, w.Shutdown())
	must(t, os.Remove(path))
	w = f.open()
	st, err := w.Status(t.Context(), &local.StatusRequest{})
	must(t, err)
	if st.Health.Ready || st.Health.ReasonCode != "tls_material_unavailable" || st.Health.Active.Revision != 2 {
		t.Fatal(st)
	}
	_, _, p.Inbounds[0].SealedCertificateRef = makeCert(t, f.dir)
	p.Access.Revision = 1
	applySnapshot(t, w, f.request(p), control.ResultState_FAILED)
	p.Access.Revision = 3
	applySnapshot(t, w, f.request(p), control.ResultState_VERIFIED)
	st, err = w.Status(t.Context(), &local.StatusRequest{})
	must(t, err)
	if !st.Health.Ready {
		t.Fatal(st)
	}
}

type retryListener struct {
	net.Listener
	calls int
}

func (l *retryListener) Accept() (net.Conn, error) {
	l.calls++
	if l.calls == 1 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return nil, net.ErrClosed
}

func TestAcceptTemporaryAndPermanentFailure(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer l.Close()
	listener := &retryListener{Listener: l}
	w := &Worker{config: &configuration{until: time.Now().Add(time.Minute)}, listeners: map[string]net.Listener{l.Addr().String(): listener, "other": l}, result: &control.Result{Active: &control.Version{Revision: 1}}}
	w.accept(listener)
	health, err := w.Status(t.Context(), &local.StatusRequest{})
	must(t, err)
	if listener.calls != 2 || health.Health.Ready || health.Health.ReasonCode != "listener_unavailable" {
		t.Fatal(listener.calls, health)
	}
}
