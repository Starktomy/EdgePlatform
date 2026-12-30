package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"edge.local/platform/contracts/device"
	pb "edge.local/platform/contracts/gen/control/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type testAPI struct {
	pb.UnimplementedMachineControlServer
	t                            *testing.T
	ca                           *x509.Certificate
	key                          ed25519.PrivateKey
	id, token                    []byte
	dir, tokenPath, caPath, addr string
	mu                           sync.Mutex
	first, renewal               proto.Message
	renewCount                   int
	stream                       func(pb.MachineControl_ConnectServer) error
	fetch                        func(*pb.ArtifactRequest, pb.MachineControl_FetchServer) error
	telemetry                    func(*pb.Telemetry)
	security                     func(context.Context, *pb.SecurityReport) (*pb.SecuritySnapshot, error)
}

func (a *testAPI) SyncSecurity(ctx context.Context, in *pb.SecurityReport) (*pb.SecuritySnapshot, error) {
	if a.security == nil {
		return a.UnimplementedMachineControlServer.SyncSecurity(ctx, in)
	}
	return a.security(ctx, in)
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newTestAPI(t *testing.T) *testAPI {
	t.Helper()
	dir := t.TempDir()
	a := &testAPI{t: t, id: random(16), token: random(32), dir: filepath.Join(dir, "node"), caPath: filepath.Join(dir, "ca.pem"), tokenPath: filepath.Join(dir, "token")}
	now := time.Now().Truncate(time.Second)
	ca := &x509.Certificate{Subject: pkix.Name{CommonName: "test ca"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	a.key = ed25519.NewKeyFromSeed(random(32))
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, a.key.Public(), a.key)
	check(t, err)
	a.ca, err = x509.ParseCertificate(der)
	check(t, err)
	check(t, os.WriteFile(a.caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	check(t, os.WriteFile(a.tokenPath, []byte(base64.RawURLEncoding.EncodeToString(a.token)+"\n"), 0600))
	key := ed25519.NewKeyFromSeed(random(32))
	tmpl := &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, a.ca, key.Public(), a.key)
	check(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(a.ca)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, ClientCAs: pool, ClientAuth: tls.VerifyClientCertIfGiven}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(cfg)))
	pb.RegisterMachineControlServer(server, a)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	a.addr = ln.Addr().String()
	go server.Serve(ln)
	t.Cleanup(server.Stop)
	return a
}

func clientCert(ctx context.Context) *x509.Certificate {
	p, _ := peer.FromContext(ctx)
	chains := p.AuthInfo.(credentials.TLSInfo).State.VerifiedChains
	if len(chains) > 0 {
		return chains[0][0]
	}
	return nil
}

func (a *testAPI) issue(csr *x509.CertificateRequest) (*pb.Certificate, error) {
	tmpl := &x509.Certificate{NotBefore: a.ca.NotBefore, NotAfter: a.ca.NotAfter, Subject: pkix.Name{CommonName: hex.EncodeToString(a.id)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.ca, csr.PublicKey, a.key)
	return &pb.Certificate{CertificateChainDer: [][]byte{der}, MachineId: a.id, RenewAfterUnix: time.Now().Add(10 * time.Minute).Unix(), Endpoints: []string{a.addr}}, err
}

func (a *testAPI) Enroll(ctx context.Context, in *pb.Enrollment) (*pb.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	csr, err := x509.ParseCertificateRequest(in.CsrDer)
	if err != nil || csr.CheckSignature() != nil || clientCert(ctx) != nil || len(in.EnrollmentId) != 16 || !bytes.Equal(a.token, in.Token) || !ed25519.Verify(csr.PublicKey.(ed25519.PublicKey), device.EnrollmentProof(in.Token, in.EnrollmentId, in.CsrDer), in.Proof) {
		return nil, errors.New("invalid enrollment")
	}
	if a.first == nil {
		a.first = in
		return nil, status.Error(codes.Unavailable, "simulated lost response")
	}
	if !proto.Equal(a.first, in) {
		return nil, errors.New("changed enrollment")
	}
	return a.issue(csr)
}

func (a *testAPI) Renew(ctx context.Context, in *pb.Renewal) (*pb.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := clientCert(ctx)
	csr, err := x509.ParseCertificateRequest(in.CsrDer)
	if err != nil || csr.CheckSignature() != nil || old == nil || len(in.RequestId) != 16 || csr.PublicKey.(ed25519.PublicKey).Equal(old.PublicKey) {
		return nil, errors.New("invalid renewal")
	}
	a.renewCount++
	if a.renewal == nil {
		a.renewal = in
		return nil, status.Error(codes.Unavailable, "simulated lost renewal")
	}
	if !proto.Equal(a.renewal, in) {
		return nil, errors.New("changed renewal")
	}
	return a.issue(csr)
}

func (a *testAPI) Connect(stream pb.MachineControl_ConnectServer) error {
	if clientCert(stream.Context()) == nil {
		return errors.New("missing client certificate")
	}
	return a.stream(stream)
}

func (a *testAPI) ReportTelemetry(stream pb.MachineControl_ReportTelemetryServer) error {
	var last uint64
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&pb.TelemetryAck{LastSeenSequence: last})
		}
		if err != nil {
			return err
		}
		last = max(last, msg.Sequence)
		a.mu.Lock()
		callback := a.telemetry
		a.mu.Unlock()
		if callback != nil {
			callback(proto.Clone(msg).(*pb.Telemetry))
		}
	}
}

func (a *testAPI) enroll() {
	a.t.Helper()
	id, err := Enroll(a.t.Context(), a.dir, []string{a.addr}, a.caPath, a.tokenPath)
	check(a.t, err)
	if id != hex.EncodeToString(a.id) {
		a.t.Fatal("wrong identity")
	}
}

func TestEnrollmentRecoveryAndRotation(t *testing.T) {
	a := newTestAPI(t)
	// Stop after generating fresh material, then resume using a second call.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Enroll(ctx, a.dir, []string{a.addr}, a.caPath, a.tokenPath); !errors.Is(err, context.Canceled) {
		t.Fatal("expected interrupted enrollment")
	}
	pending, err := openStore(a.dir, true)
	check(t, err)
	csr := pending.Pending.CSR
	pending.dir.Close()
	a.enroll()
	a.mu.Lock()
	same := bytes.Equal(csr, a.first.(*pb.Enrollment).CsrDer)
	a.mu.Unlock()
	if !same {
		t.Fatal("retry used another CSR")
	}
	st, err := openStore(a.dir, false)
	check(t, err)
	oldSeed := st.Seed
	if st.Pending != nil {
		t.Fatal("temporary credential still present")
	}
	if _, err := openStore(a.dir, false); err == nil {
		t.Fatal("multiple writers allowed")
	}
	st.dir.Close()
	if _, err := Renew(ctx, a.dir); !errors.Is(err, context.Canceled) {
		t.Fatal("expected interrupted renewal")
	}
	st, err = openStore(a.dir, false)
	check(t, err)
	nextSeed := st.Pending.Seed
	st.dir.Close()
	id, err := Renew(t.Context(), a.dir)
	check(t, err)
	if id != hex.EncodeToString(a.id) {
		t.Fatal("wrong identity after renewal")
	}
	st, err = openStore(a.dir, false)
	check(t, err)
	defer st.dir.Close()
	if st.Pending != nil || bytes.Equal(st.Seed, oldSeed) || !bytes.Equal(st.Seed, nextSeed) {
		t.Fatal("failed key rotation")
	}
	token, err := os.ReadFile(a.tokenPath)
	check(t, err)
	data, err := os.ReadFile(filepath.Join(a.dir, "state.json"))
	check(t, err)
	if bytes.Contains(data, bytes.TrimSpace(token)) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(a.token))) {
		t.Fatal("token copied to state")
	}
	if _, err := st.identity(x509.NewCertPool()); err == nil {
		t.Fatal("untrusted leaf accepted")
	}
}

func TestTelemetryInventoryReport(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	received := make(chan *pb.Telemetry, 1)
	a.mu.Lock()
	a.telemetry = func(msg *pb.Telemetry) {
		select {
		case received <- msg:
		default:
		}
	}
	a.mu.Unlock()
	accepted := welcome(1)
	bootSeen := make(chan []byte, 1)
	a.stream = func(conn pb.MachineControl_ConnectServer) error {
		frame, err := conn.Recv()
		if err != nil {
			return err
		}
		hello := frame.GetHello()
		if hello == nil || !slices.Contains(hello.Capabilities, telemetryCapability) {
			return errors.New("missing telemetry capability")
		}
		bootSeen <- bytes.Clone(hello.BootId)
		if conn.Send(accepted) != nil {
			return errors.New("welcome failed")
		}
		<-conn.Context().Done()
		return conn.Context().Err()
	}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, a.dir) }()
	var msg *pb.Telemetry
	select {
	case msg = <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("telemetry sample was not reported")
	}
	boot := <-bootSeen
	if !proto.Equal(msg.Session, accepted.Session) || !bytes.Equal(msg.BootId, boot) || msg.Sequence != 1 || msg.Inventory == nil || msg.Resources == nil ||
		msg.Inventory.Hostname == "" || msg.Inventory.Os != runtime.GOOS || msg.Inventory.Arch != runtime.GOARCH ||
		msg.Inventory.LogicalCpus == 0 || msg.Resources.MemoryUsedBytes > msg.Inventory.MemoryTotalBytes {
		t.Fatalf("invalid sample: %+v", msg)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("run result: %v", err)
	}
}

func welcome(epoch uint64) *pb.ControlFrame {
	s := &pb.Session{Epoch: epoch, SessionId: random(16)}
	return &pb.ControlFrame{Session: s, Body: &pb.ControlFrame_Welcome{Welcome: &pb.Welcome{Session: s, HeartbeatSeconds: 1, LeaseSeconds: 3}}}
}

func TestProbeOutboxRestart(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	s, err := openStore(a.dir, false)
	check(t, err)
	check(t, s.welcome(welcome(5)))
	for _, frame := range []*pb.ControlFrame{welcome(4), welcome(5), {}} {
		if !errors.Is(s.welcome(frame), errFrame) {
			t.Fatal("accepted stale hello")
		}
	}
	bad := welcome(6)
	bad.Session = welcome(6).Session
	if !errors.Is(s.welcome(bad), errFrame) {
		t.Fatal("accepted mismatched session")
	}
	p := &pb.LinkProbe{JobId: random(16), Nonce: random(32), DeadlineUnix: time.Now().Add(time.Minute).Unix()}
	r, err := s.probe(p)
	check(t, err)
	s.dir.Close()
	s, err = openStore(a.dir, false)
	check(t, err)
	defer s.dir.Close()
	check(t, s.welcome(welcome(6)))
	next, err := s.probe(p)
	check(t, err)
	if len(s.Receipts) != 1 || !bytes.Equal(next.ID, r.ID) || next.Epoch != 5 {
		t.Fatal("changed replay")
	}
	p.Nonce = random(32)
	if _, err := s.probe(p); err == nil {
		t.Fatal("accepted conflicting probe")
	}
	p.JobId = random(16)
	p.DeadlineUnix = time.Now().Unix() - 1
	if _, err := s.probe(p); err == nil {
		t.Fatal("accepted expired probe")
	}
	a1 := &pb.ReceiptAck{ReceiptId: r.ID, Disposition: pb.Disposition_RETRY}
	if !errors.Is(s.ack(a1), errDisconnected) || len(s.Receipts) != 1 {
		t.Fatal("missing retry")
	}
	a1.Disposition = pb.Disposition_DUPLICATE
	check(t, s.ack(a1))
	if len(s.Receipts) != 0 {
		t.Fatal("receipt not cleared")
	}
}

func TestControlReconnectAndReplay(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	// Rotate on startup and try an unreachable endpoint before the live API.
	st, err := openStore(a.dir, false)
	check(t, err)
	st.RenewAfter = time.Now().Unix() - 1
	st.Endpoints = []string{"127.0.0.1:1", a.addr}
	check(t, st.save())
	st.dir.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	var last *pb.LinkReport
	var boot []byte
	var epoch uint64
	var mu sync.Mutex
	done := make(chan error, 1)
	a.stream = func(conn pb.MachineControl_ConnectServer) error {
		mu.Lock()
		defer mu.Unlock()
		fail := func(reason string) error {
			err := errors.New(reason)
			select {
			case done <- err:
			default:
			}
			cancel()
			return err
		}
		epoch++
		frame, err := conn.Recv()
		h := frame.GetHello()
		if err != nil || frame.Session != nil || len(h.GetBootId()) != 16 || h.AgentVersion == "" {
			return fail("invalid hello")
		}
		if epoch == 1 {
			boot = h.BootId
		}
		if !bytes.Equal(h.BootId, boot) {
			return fail("boot identity changed")
		}
		w := welcome(epoch)
		if err := conn.Send(w); err != nil {
			return fail("sending welcome")
		}
		session := w.Session
		switch epoch {
		case 1:
			p := &pb.LinkProbe{JobId: random(16), Nonce: random(32), DeadlineUnix: time.Now().Add(time.Minute).Unix()}
			if conn.Send(&pb.ControlFrame{Session: session, Body: &pb.ControlFrame_LinkProbe{LinkProbe: p}}) != nil {
				return fail("probe write")
			}
			frame, err = conn.Recv()
			last = frame.GetLinkReport()
			if err != nil || !sameSession(frame.Session, session) || last == nil || !bytes.Equal(last.JobId, p.JobId) || !bytes.Equal(last.Nonce, p.Nonce) || len(last.ReceiptId) != 16 || last.ExecutedUnderEpoch != 1 {
				return fail("invalid report")
			}
			// Lose the server ACK and force a new session.
			return status.Error(codes.Unavailable, "response dropped")
		case 2:
			if len(h.PendingReceipts) != 1 || !bytes.Equal(h.PendingReceipts[0], last.ReceiptId) {
				return fail("outbox missing in second hello")
			}
			frame, err = conn.Recv()
			if err != nil || !sameSession(frame.Session, session) || !proto.Equal(frame.GetLinkReport(), last) {
				return fail("lost immutable receipt")
			}
			ack := &pb.ReceiptAck{ReceiptId: last.ReceiptId, Disposition: pb.Disposition_DUPLICATE}
			if conn.Send(&pb.ControlFrame{Session: session, Body: &pb.ControlFrame_ReceiptAck{ReceiptAck: ack}}) != nil {
				return fail("ack write")
			}
			frame, err = conn.Recv()
			if err != nil || !sameSession(frame.Session, session) || frame.GetHeartbeat().GetNonce() == 0 {
				return fail("missing heartbeat")
			}
			if conn.Send(&pb.ControlFrame{Session: session, Body: &pb.ControlFrame_LeaseRenewed{LeaseRenewed: frame.GetHeartbeat()}}) != nil {
				return fail("heartbeat echo")
			}
			if conn.Send(&pb.ControlFrame{Session: session, Body: &pb.ControlFrame_Instruction{Instruction: &pb.Instruction{Phase: pb.Phase_APPLY}}}) != nil {
				return fail("instruction write")
			}
			if _, err = conn.Recv(); err == nil {
				return fail("unexpected deployment acceptance")
			}
			return nil
		case 3:
			if len(h.PendingReceipts) != 0 {
				return fail("ACK not durable")
			}
			frame, err = conn.Recv()
			if err != nil || frame.GetHeartbeat() == nil {
				return fail("missing heartbeat on third session")
			}
			// Refuse to echo. A stale lease must stop this stream.
			if _, err = conn.Recv(); err == nil {
				return fail("more traffic on stale lease")
			}
			return nil
		case 4:
			done <- nil
			cancel()
			return nil
		default:
			return fail("unexpected session")
		}
	}
	err = Run(ctx, a.dir)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	check(t, <-done)
	a.mu.Lock()
	if a.renewCount != 2 {
		t.Errorf("automatic renewal calls = %d", a.renewCount)
	}
	a.mu.Unlock()
}

func TestInvalidSettings(t *testing.T) {
	for _, addr := range []string{"", "http://example.org:443", "example.org:0", "host:65536", "user@host:90", "host:9090/path", "127.0.0.1", ":443"} {
		if _, err := endpoints([]string{addr}); err == nil {
			t.Fatalf("accepted %q", addr)
		}
	}
	dir := t.TempDir()
	check(t, os.Symlink("/dev/null", filepath.Join(dir, "state.json")))
	if _, err := openStore(dir, true); err == nil {
		t.Fatal("symlinked state accepted")
	}
}

func TestInvalidCertificateReplyKeepsOriginalIdentity(t *testing.T) {
	a := newTestAPI(t)
	a.enroll()
	st, err := openStore(a.dir, false)
	check(t, err)
	defer st.dir.Close()
	original := st.Leaf
	st.Pending, err = newApplication()
	check(t, err)
	parsed, err := x509.ParseCertificateRequest(st.Pending.CSR)
	check(t, err)
	issued, err := a.issue(parsed)
	check(t, err)
	for _, mutate := range []func(*pb.Certificate){
		func(c *pb.Certificate) { c.MachineId = random(16) },
		func(c *pb.Certificate) { c.CertificateChainDer = [][]byte{original} },
		func(c *pb.Certificate) { c.CertificateChainDer = append(c.CertificateChainDer, a.ca.Raw) },
		func(c *pb.Certificate) { c.RenewAfterUnix = a.ca.NotAfter.Unix() },
		func(c *pb.Certificate) { c.Endpoints = []string{"bad://addr:1234"} },
	} {
		wrong := proto.Clone(issued).(*pb.Certificate)
		mutate(wrong)
		if st.install(wrong) == nil || !bytes.Equal(st.Leaf, original) || st.Pending == nil {
			t.Fatal("invalid certificate response replaced identity")
		}
	}
}
