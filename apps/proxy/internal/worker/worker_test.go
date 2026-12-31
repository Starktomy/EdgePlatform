package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	access "edge.local/platform/contracts/gen/access/v1"
	artifact "edge.local/platform/contracts/gen/artifact/v1"
	control "edge.local/platform/contracts/gen/control/v1"
	local "edge.local/platform/contracts/gen/local/v1"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func id() []byte { b := make([]byte, 16); rand.Read(b); return b }

type fixture struct {
	t                                         *testing.T
	dir, target                               string
	http, socks                               netip.AddrPort
	machine, principal, entitlement, ep1, ep2 []byte
}

func newFixture(t *testing.T, target string) *fixture {
	dir, err := os.MkdirTemp("", "ep-")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		must(t, err)
		return l
	}
	a, b := reserve(), reserve()
	defer a.Close()
	defer b.Close()
	return &fixture{t: t, dir: dir, target: target, http: a.Addr().(*net.TCPAddr).AddrPort(), socks: b.Addr().(*net.TCPAddr).AddrPort(),
		machine: id(), principal: id(), entitlement: id(), ep1: id(), ep2: id()}
}

func testQuotaGrant(entitlement []byte) *access.Grant {
	id := make([]byte, 16)
	period := make([]byte, 16)
	id[0], period[0] = 1, 1
	copy(id[1:], entitlement[:15])
	copy(period[1:], entitlement[1:16])
	return &access.Grant{Id: id, EntitlementId: entitlement, PeriodId: period,
		ReservedUnits: 1 << 30, ValidUntilMs: time.Now().Add(2 * time.Hour).UnixMilli(), PolicyRevision: 1}
}

func (f *fixture) plan(revision, generation uint64, hash []byte) *artifact.ProxyPlan {
	in := func(protocol string, endpoint []byte, port uint16) *artifact.Inbound {
		return &artifact.Inbound{Protocol: protocol, RealmId: f.machine, EndpointId: endpoint, LinkTransport: "tcp", SecurityMode: "none", RequireDisconnect: true,
			Listener: &artifact.Listener{Address: loopback.AsSlice(), Transport: artifact.Listener_TCP, Port: uint32(port)}}
	}
	a := &access.AccessBundle{FullSnapshot: true, AssignmentId: f.machine, Revision: revision,
		ExpiresAtMs: time.Now().Add(time.Hour).UnixMilli(), Grants: []*access.Grant{testQuotaGrant(f.entitlement)}}
	if hash != nil {
		login := &access.ForwardLogin{Username: "test", AllowedProtocols: []string{"http", "socks5"}, Material: &access.ForwardLogin_SealedVerifier{SealedVerifier: hash}}
		a.Upsert = []*access.Binding{{PrincipalId: f.principal, CredentialId: f.principal, Generation: generation, EntitlementId: f.entitlement,
			EndpointIds: [][]byte{f.ep1, f.ep2}, RealmId: f.machine, ValidFromMs: time.Now().Add(-time.Minute).UnixMilli(),
			ValidUntilMs: a.ExpiresAtMs, Identity: &access.Binding_Login{Login: login}}}
	}
	return &artifact.ProxyPlan{Access: a, Inbounds: []*artifact.Inbound{in("http", f.ep1, f.http.Port()), in("socks5", f.ep2, f.socks.Port())}}
}

func (f *fixture) request(p *artifact.ProxyPlan) *local.ExecuteRequest {
	f.t.Helper()
	return f.requestSchema(p, 1)
}

func (f *fixture) requestSchema(p *artifact.ProxyPlan, schema uint32) *local.ExecuteRequest {
	f.t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(p)
	must(f.t, err)
	digest := sha256.Sum256(raw)
	v := &control.Version{Target: &control.Target{Module: control.Module_PROXY, ResourceId: f.machine, AssignmentId: f.machine},
		Revision: p.Access.Revision, ContentSha256: digest[:]}
	m := &artifact.Manifest{MachineId: f.machine, Desired: v, SchemaVersion: schema, ExpiresAtMs: p.Access.ExpiresAtMs, Payload: &artifact.Manifest_Proxy{Proxy: p}}
	data, err := proto.Marshal(m)
	must(f.t, err)
	key := sha256.Sum256(data)
	must(f.t, os.WriteFile(filepath.Join(f.dir, "artifacts", hex.EncodeToString(key[:])), data, 0600))
	return &local.ExecuteRequest{SchemaVersion: 1, LocalHandle: key[:], SessionEpoch: 5, Instruction: &control.Instruction{
		JobId: id(), OperationId: id(), ArtifactId: id(), CoordinatorEpoch: 2, Phase: control.Phase_APPLY, Desired: v, FullSnapshot: true,
		ArtifactSha256: key[:], ExecuteBeforeUnix: time.Now().Add(time.Minute).Unix()}}
}

func (f *fixture) open() *Worker {
	w, err := Open(f.dir, f.target)
	must(f.t, err)
	f.t.Cleanup(w.Close)
	return w
}

func (f *fixture) start() (local.WorkloadClient, func()) {
	w := f.open()
	ctx, cancel := context.WithCancel(f.t.Context())
	done := make(chan error, 1)
	go func() { done <- w.Serve(ctx) }()
	socket := filepath.Join(f.dir, "worker.sock")
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(f.t, err)
	cli := local.NewWorkloadClient(conn)
	wait, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	got, err := cli.Describe(wait, &local.DescribeRequest{}, grpc.WaitForReady(true))
	must(f.t, err)
	if got.Module != control.Module_PROXY {
		f.t.Fatal(got)
	}
	info, err := os.Stat(socket)
	must(f.t, err)
	if info.Mode().Perm() != 0600 {
		f.t.Fatal("worker socket permissions")
	}
	return cli, func() { cancel(); conn.Close(); must(f.t, <-done); w.Close() }
}

func hash(t *testing.T, s string) []byte {
	raw, err := bcrypt.GenerateFromPassword([]byte(s), bcrypt.DefaultCost)
	must(t, err)
	return raw
}

func dial(t *testing.T, addr netip.AddrPort) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp4", addr.String(), 2*time.Second)
	must(t, err)
	t.Cleanup(func() { c.Close() })
	must(t, c.SetDeadline(time.Now().Add(12*time.Second)))
	return c
}

func (f *fixture) requestHTTP(method, target, pass string, expect int) net.Conn {
	f.t.Helper()
	c := dial(f.t, f.http)
	path := "http://" + target + "/test"
	if method == "CONNECT" {
		path = target
	}
	auth := ""
	if pass != "" {
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("test:"+pass)) + "\r\n"
	}
	_, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n%sAuthorization: should-not-forward\r\nProxy-Connection: keep-alive\r\n\r\n", method, path, target, auth)
	must(f.t, err)
	response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	must(f.t, err)
	if response.StatusCode != expect {
		f.t.Fatalf("HTTP %s status %d expected %d", method, response.StatusCode, expect)
	}
	if method == "GET" && expect == 200 {
		b, err := io.ReadAll(response.Body)
		must(f.t, err)
		if string(b) != "ok" {
			f.t.Fatalf("origin response %q", b)
		}
	}
	return c
}

func exchange(t *testing.T, c net.Conn, request, want []byte) {
	t.Helper()
	_, err := c.Write(request)
	must(t, err)
	buf := make([]byte, len(want))
	_, err = io.ReadFull(c, buf)
	must(t, err)
	if !bytes.Equal(buf, want) {
		t.Fatalf("got %x want %x", buf, want)
	}
}

func (f *fixture) socksTunnel(pass string, target netip.AddrPort, want byte) net.Conn {
	f.t.Helper()
	c := dial(f.t, f.socks)
	exchange(f.t, c, []byte{5, 2, 0, 2}, []byte{5, 2})
	credentials := append([]byte{1, 4, 't', 'e', 's', 't', byte(len(pass))}, pass...)
	if want == 255 {
		exchange(f.t, c, credentials, []byte{1, 1})
		return c
	}
	exchange(f.t, c, credentials, []byte{1, 0})
	msg := append([]byte{5, 1, 0, 1}, target.Addr().AsSlice()...)
	msg = append(msg, byte(target.Port()>>8), byte(target.Port()))
	exchange(f.t, c, msg, []byte{5, want, 0, 1, 0, 0, 0, 0, 0, 0})
	return c
}

func closed(t *testing.T, c net.Conn, wait time.Duration) {
	t.Helper()
	must(t, c.SetReadDeadline(time.Now().Add(wait)))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatal("still open")
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("connection not terminated")
	}
}

func TestSessionReplayDuringSOCKSAuthentication(t *testing.T) {
	f := newFixture(t, "127.0.0.1:8080")
	w := f.open()
	request := f.request(f.plan(1, 1, hash(t, "first")))
	first := applySnapshot(t, w, request, control.ResultState_VERIFIED)
	client := dial(t, f.socks)
	exchange(t, client, []byte{5, 1, 2}, []byte{5, 2})

	replay := proto.Clone(request).(*local.ExecuteRequest)
	replay.SessionEpoch++
	result := applySnapshot(t, w, replay, control.ResultState_VERIFIED)
	if result.ExecutedUnderEpoch != replay.SessionEpoch || bytes.Equal(result.ReceiptId, first.ReceiptId) {
		t.Fatal("replay did not produce a receipt for the new session")
	}
	applySnapshot(t, w, request, control.ResultState_FAILED)
	exchange(t, client, []byte("\x01\x04test\x05first"), []byte{1, 0})

	// A genuinely new credential must still terminate the pending connection.
	rotation := f.request(f.plan(2, 2, hash(t, "second")))
	rotation.SessionEpoch = replay.SessionEpoch
	applySnapshot(t, w, rotation, control.ResultState_VERIFIED)
	closed(t, client, time.Second)
}

func TestUnixWorkerAndAuth(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test" || r.RequestURI != "/test" || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Proxy-Connection") != "" {
			t.Error("proxy headers leaked or non-origin request")
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	f := newFixture(t, origin.Listener.Addr().String())
	cli, stop := f.start()
	defer stop()
	if _, err := Open(f.dir, f.target); err == nil {
		t.Fatal("second worker acquired state")
	}
	apply := func(req *local.ExecuteRequest) *control.Result {
		t.Helper()
		r, err := cli.Execute(t.Context(), req)
		must(t, err)
		if r.State != control.ResultState_VERIFIED || !proto.Equal(r.Active, req.Instruction.Desired) ||
			!proto.Equal(r.Requested, r.Active) || len(r.ReceiptId) != 16 || r.ExecutedUnderEpoch != req.SessionEpoch || r.CoordinatorEpoch != req.Instruction.CoordinatorEpoch {
			t.Fatalf("result %v", r)
		}
		return r
	}
	original := f.request(f.plan(1, 1, hash(t, "one")))
	r := apply(original)
	if !proto.Equal(r, apply(original)) {
		t.Fatal("non-idempotent retry")
	}
	f.requestHTTP("GET", f.target, "", 407).Close()
	f.requestHTTP("GET", f.target, "bad", 407).Close()
	f.requestHTTP("GET", f.target, "one", 200).Close()
	f.requestHTTP("GET", "localhost:80", "one", 403).Close()
	f.requestHTTP("CONNECT", "127.0.0.1:1", "one", 403).Close()
	anon := dial(t, f.socks)
	exchange(t, anon, []byte{5, 1, 0}, []byte{5, 255})
	f.socksTunnel("bad", netip.AddrPort{}, 255).Close()
	f.socksTunnel("one", netip.MustParseAddrPort("127.0.0.1:1"), 2).Close()
	tunnel := f.requestHTTP("CONNECT", f.target, "one", 200)
	socks := f.socksTunnel("one", netip.MustParseAddrPort(f.target), 0)
	for _, c := range []net.Conn{tunnel, socks} {
		_, err := fmt.Fprintf(c, "GET /test HTTP/1.1\r\nHost: %s\r\n\r\n", f.target)
		must(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		must(t, err)
		data, err := io.ReadAll(resp.Body)
		must(t, err)
		if string(data) != "ok" {
			t.Fatal("bad tunnel")
		}
	}
	state, err := cli.Status(t.Context(), &local.StatusRequest{})
	must(t, err)
	if state.ActiveConnections != 2 {
		t.Fatalf("active %d", state.ActiveConnections)
	}
	result := apply(f.request(f.plan(2, 2, hash(t, "two"))))
	if len(result.Access.Changed) != 1 || result.Access.Changed[0].ClosedConnections != 2 {
		t.Fatal("missing disconnect evidence")
	}
	closed(t, tunnel, time.Second)
	closed(t, socks, time.Second)
	f.requestHTTP("GET", f.target, "one", 407).Close()
	tunnel = f.requestHTTP("CONNECT", f.target, "two", 200)
	apply(f.request(f.plan(3, 0, nil)))
	closed(t, tunnel, time.Second)
	f.requestHTTP("GET", f.target, "two", 407).Close()
}

func TestForwardAccountBoundToGrantExpiry(t *testing.T) {
	f := newFixture(t, "127.0.0.1:18093")
	w := f.open()
	plan := f.plan(1, 1, hash(t, "test-login"))
	grant := plan.Access.Grants[0]
	grant.ValidUntilMs = time.Now().Add(20 * time.Second).UnixMilli()
	cfg, err := w.load(f.request(plan), false)
	must(t, err)
	if cfg.users["test"].until.UnixMilli() != grant.ValidUntilMs {
		t.Fatal("grant expiry ignored")
	}
	grant.ValidUntilMs = time.Now().Add(-time.Second).UnixMilli()
	expired := f.request(plan)
	if _, err = w.load(expired, false); err == nil {
		t.Fatal("expired grant accepted")
	}
	cfg, err = w.load(expired, true)
	must(t, err)
	if cfg.users["test"].valid(time.Now()) {
		t.Fatal("expired grant restored access")
	}
}
