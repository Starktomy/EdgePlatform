package machinestream

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	pb "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	t                  *testing.T
	ctx                context.Context
	db                 *sql.DB
	org, machine, cert []byte
}

// Only touch a randomly named database on the explicit disposable test socket.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	cfg.ParseTime = true
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { admin.Close() })
	name := "edge_stream_" + hex.EncodeToString(random(16))
	_, err = admin.Exec("CREATE DATABASE " + name)
	must(t, err)
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	must(t, err)
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	must(t, migrations.Apply(ctx, db, "../../../../db/schema.sql"))
	f := &fixture{t: t, ctx: ctx, db: db, org: random(16), machine: random(16), cert: random(32)}
	f.exec("INSERT INTO organizations(id,name) VALUES (?,'test')", f.org)
	f.exec(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'test','local','enrolled',5,'[]')`, f.machine, f.org)
	f.exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,?,?,X'01',?,?,5,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, f.cert, f.machine, random(32), random(16), random(32))
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	_, err := f.db.ExecContext(f.ctx, q, args...)
	must(f.t, err)
}

func (f *fixture) count(want int, q string, args ...any) {
	f.t.Helper()
	var n int
	must(f.t, f.db.QueryRowContext(f.ctx, q, args...).Scan(&n))
	if n != want {
		f.t.Fatalf("count got %d expected %d: %s", n, want, q)
	}
}

func (f *fixture) queue() *pb.LinkReport {
	r := &pb.LinkReport{JobId: random(16), Nonce: random(32), ReceiptId: random(16)}
	f.exec("INSERT INTO jobs(id,org_id,client_key,request_digest,state,deadline) VALUES(?,?,?,?,'queued',UTC_TIMESTAMP(6)+INTERVAL 2 MINUTE)", r.JobId, f.org, random(16), random(32))
	f.exec("INSERT INTO machine_probes(job_id,machine_id,nonce,created_at) VALUES(?,?,?,UTC_TIMESTAMP(6))", r.JobId, f.machine, r.Nonce)
	return r
}

// Peer authentication belongs to the parent server. The in-memory gRPC
// transport here tests the generated bidirectional stream and its cancellation.
type adapter struct {
	pb.UnimplementedMachineControlServer
	s             *Service
	machine, cert []byte
}

func (a *adapter) Connect(stream pb.MachineControl_ConnectServer) error {
	return a.s.Connect(a.machine, a.cert, stream)
}

func (f *fixture) dial(s *Service) pb.MachineControl_ConnectClient {
	f.t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	pb.RegisterMachineControlServer(server, &adapter{s: s, machine: f.machine, cert: f.cert})
	go server.Serve(listener)
	f.t.Cleanup(func() { server.Stop(); listener.Close() })
	conn, err := grpc.NewClient("passthrough:///test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	must(f.t, err)
	f.t.Cleanup(func() { conn.Close() })
	stream, err := pb.NewMachineControlClient(conn).Connect(f.ctx)
	must(f.t, err)
	return stream
}

func hello() *pb.NodeFrame {
	return &pb.NodeFrame{Body: &pb.NodeFrame_Hello{Hello: &pb.Hello{BootId: random(16), AgentVersion: "test"}}}
}

type peer struct {
	t       *testing.T
	wire    pb.MachineControl_ConnectClient
	session *pb.Session
}

func (f *fixture) open(s *Service, epoch uint64) *peer {
	f.t.Helper()
	stream := f.dial(s)
	must(f.t, stream.Send(hello()))
	m, err := stream.Recv()
	must(f.t, err)
	w := m.GetWelcome()
	if w == nil || len(m.GetSession().GetSessionId()) != 16 || m.Session.Epoch != epoch ||
		!bytes.Equal(m.Session.SessionId, w.GetSession().GetSessionId()) || w.Session.Epoch != epoch ||
		w.HeartbeatSeconds == 0 || w.LeaseSeconds == 0 || len(w.Endpoints) != len(s.endpoints()) {
		f.t.Fatalf("welcome %v", m)
	}
	return &peer{f.t, stream, m.Session}
}

func (p *peer) recv() *pb.ControlFrame {
	p.t.Helper()
	m, err := p.wire.Recv()
	must(p.t, err)
	if !bytes.Equal(m.GetSession().GetSessionId(), p.session.SessionId) || m.Session.Epoch != p.session.Epoch {
		p.t.Fatalf("wrong session %v", m)
	}
	return m
}

func (p *peer) heartbeat(n uint64) {
	p.t.Helper()
	must(p.t, p.wire.Send(&pb.NodeFrame{Session: p.session, Body: &pb.NodeFrame_Heartbeat{Heartbeat: &pb.Heartbeat{Nonce: n}}}))
	if m := p.recv(); m.GetLeaseRenewed() == nil || m.GetLeaseRenewed().Nonce != n {
		p.t.Fatalf("heartbeat %v", m)
	}
}

func (p *peer) probe(r *pb.LinkReport) {
	p.t.Helper()
	m := p.recv().GetLinkProbe()
	if m == nil || !bytes.Equal(m.JobId, r.JobId) || !bytes.Equal(m.Nonce, r.Nonce) || m.DeadlineUnix <= 0 {
		p.t.Fatalf("probe %v", m)
	}
}

func (p *peer) report(r *pb.LinkReport, d pb.Disposition) {
	p.t.Helper()
	must(p.t, p.wire.Send(&pb.NodeFrame{Session: p.session, Body: &pb.NodeFrame_LinkReport{LinkReport: r}}))
	m := p.recv().GetReceiptAck()
	if m == nil || !bytes.Equal(m.ReceiptId, r.ReceiptId) || m.Disposition != d {
		p.t.Fatalf("receipt %v want %v", m, d)
	}
}

func (p *peer) close() {
	p.t.Helper()
	must(p.t, p.wire.CloseSend())
	if _, err := p.wire.Recv(); !errors.Is(err, io.EOF) {
		p.t.Fatalf("expected EOF, got %v", err)
	}
}

func TestMultiAPIReceiptRecovery(t *testing.T) {
	f := newFixture(t)
	apiA := New(f.db, random(16), []string{"a", "b"}, 100*time.Millisecond, 5*time.Second)
	apiB := New(f.db, random(16), []string{"b", "a"}, 100*time.Millisecond, 5*time.Second)
	r := f.queue()
	a := f.open(apiA, 1)
	a.probe(r)
	a.heartbeat(1234567)
	r.ExecutedUnderEpoch = 1
	b := f.open(apiB, 2)
	b.probe(r)
	if bytes.Equal(a.session.SessionId, b.session.SessionId) {
		t.Fatal("reused session ID")
	}
	_ = a.wire.Send(&pb.NodeFrame{Session: a.session, Body: &pb.NodeFrame_LinkReport{LinkReport: r}})
	if _, err := a.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("old stream %v", err)
	}
	f.count(1, `SELECT COUNT(*) FROM machine_sessions s JOIN machines m ON m.id=s.machine_id
 WHERE s.owner_api=? AND s.epoch=2 AND s.session_id=? AND m.lifecycle='online' AND m.session_epoch=2`, apiB.owner, b.session.SessionId)
	f.count(1, "SELECT COUNT(*) FROM machine_probes WHERE delivered_session_epoch=1 AND receipt_id IS NULL")
	f.count(1, "SELECT COUNT(*) FROM jobs WHERE state='running'")
	b.heartbeat(0)
	b.report(r, pb.Disposition_STORED)
	b.report(r, pb.Disposition_DUPLICATE)
	f.count(1, `SELECT COUNT(*) FROM jobs j JOIN machine_probes p ON j.id=p.job_id
 WHERE j.state='completed' AND j.decision='commit' AND j.decided_at IS NOT NULL AND p.executed_under_epoch=1
 AND p.received_at IS NOT NULL AND p.receipt_id=?`, r.ReceiptId)
	r.ReceiptId = random(16)
	b.report(r, pb.Disposition_QUARANTINE)
	b.close()
	f.count(0, "SELECT COUNT(*) FROM machine_sessions")
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='unknown' AND session_epoch=2")
	c := f.open(apiA, 3)
	c.heartbeat(88)
	durable := f.queue()
	c.probe(durable)
	durable.ExecutedUnderEpoch = 3
	c.close()
	// The next replica must accept a persisted report even before redispatch.
	apiB.heartbeat = time.Second
	stream := f.dial(apiB)
	h := hello()
	h.GetHello().PendingReceipts = [][]byte{durable.ReceiptId}
	must(t, stream.Send(h))
	welcome, err := stream.Recv()
	must(t, err)
	resumed := &peer{t, stream, welcome.GetWelcome().GetSession()}
	resumed.report(durable, pb.Disposition_STORED)
	resumed.close()
	f.count(1, "SELECT COUNT(*) FROM machine_probes WHERE receipt_id=? AND delivered_session_epoch=3 AND executed_under_epoch=3", durable.ReceiptId)
}

func TestReportValidation(t *testing.T) {
	f := newFixture(t)
	api := New(f.db, random(16), nil, 100*time.Millisecond, 5*time.Second)
	f.open(api, 1).close()
	first := f.queue()
	second := f.queue()
	p := f.open(api, 2)
	p.probe(first)
	first.ExecutedUnderEpoch = 1
	p.report(first, pb.Disposition_QUARANTINE)
	first.ExecutedUnderEpoch = 3
	p.report(first, pb.Disposition_QUARANTINE)
	first.ExecutedUnderEpoch = 2
	first.Nonce[0] ^= 1
	p.report(first, pb.Disposition_QUARANTINE)
	first.Nonce[0] ^= 1
	second.ExecutedUnderEpoch = 2
	p.report(second, pb.Disposition_QUARANTINE)
	f.count(0, "SELECT COUNT(*) FROM machine_probes WHERE receipt_id IS NOT NULL")
	p.report(first, pb.Disposition_STORED)
	p.probe(second)
	second.ReceiptId = first.ReceiptId
	p.report(second, pb.Disposition_QUARANTINE)
	second.ReceiptId = random(16)
	f.exec("UPDATE jobs SET deadline=UTC_TIMESTAMP(6) WHERE id=?", second.JobId)
	p.report(second, pb.Disposition_SUPERSEDED)
	f.count(1, "SELECT COUNT(*) FROM jobs WHERE id=? AND state='failed' AND decision IS NULL", second.JobId)
	f.count(1, "SELECT COUNT(*) FROM machine_probes WHERE receipt_id IS NOT NULL")
	f.exec("UPDATE jobs SET deadline=UTC_TIMESTAMP(6) WHERE id=?", first.JobId)
	p.report(first, pb.Disposition_DUPLICATE)
	p.close()
	expired := f.queue()
	f.exec("UPDATE jobs SET deadline=UTC_TIMESTAMP(6) WHERE id=?", expired.JobId)
	foreign := f.queue()
	f.exec("UPDATE jobs SET org_id=? WHERE id=?", random(16), foreign.JobId)
	q := f.open(api, 3)
	q.heartbeat(101)
	f.count(1, "SELECT COUNT(*) FROM jobs WHERE id=? AND state='cancelled'", expired.JobId)
	f.count(1, "SELECT COUNT(*) FROM jobs WHERE id=? AND state='queued'", foreign.JobId)
	foreign.ExecutedUnderEpoch = 3
	q.report(foreign, pb.Disposition_QUARANTINE)
	q.close()
}

func TestSessionGuards(t *testing.T) {
	f := newFixture(t)
	api := New(f.db, random(16), nil, 100*time.Millisecond, 3*time.Second)
	reject := func(frame *pb.NodeFrame, code codes.Code) {
		t.Helper()
		stream := f.dial(api)
		must(t, stream.Send(frame))
		if _, err := stream.Recv(); status.Code(err) != code {
			t.Fatalf("expected %v got %v", code, err)
		}
	}
	bad := hello()
	bad.Session = &pb.Session{SessionId: random(16), Epoch: 1}
	reject(bad, codes.InvalidArgument)
	reject(&pb.NodeFrame{Body: &pb.NodeFrame_Heartbeat{Heartbeat: &pb.Heartbeat{}}}, codes.InvalidArgument)
	actual := f.cert
	f.cert = random(32)
	reject(hello(), codes.Unauthenticated)
	f.cert = actual
	f.exec("UPDATE machines SET auth_epoch=6")
	reject(hello(), codes.Unauthenticated)
	f.exec("UPDATE machines SET auth_epoch=5")
	f.count(1, "SELECT COUNT(*) FROM machines WHERE session_epoch=0 AND lifecycle='enrolled'")
	p := f.open(api, 1)
	p.heartbeat(7)
	f.exec("UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6)")
	if _, err := p.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("revocation %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM machine_sessions")
	reject(hello(), codes.Unauthenticated)
	f.exec("UPDATE machine_credentials SET revoked_at=NULL")
	p = f.open(api, 2)
	f.exec("UPDATE machines SET auth_epoch=6")
	_ = p.wire.Send(&pb.NodeFrame{Session: p.session, Body: &pb.NodeFrame_Heartbeat{Heartbeat: &pb.Heartbeat{Nonce: 48}}})
	if _, err := p.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("lost auth epoch %v", err)
	}
	f.exec("UPDATE machine_credentials SET auth_epoch=6")
	p = f.open(api, 3)
	f.exec("UPDATE machine_sessions SET owner_api=?", random(16))
	if _, err := p.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("changed owner %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM machine_sessions WHERE epoch=3")
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='online'")
	p = f.open(api, 4)
	must(t, p.wire.Send(&pb.NodeFrame{Session: &pb.Session{SessionId: random(16), Epoch: 4}, Body: &pb.NodeFrame_Heartbeat{Heartbeat: &pb.Heartbeat{}}}))
	if _, err := p.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("forged session %v", err)
	}
	p = f.open(api, 5)
	f.exec("UPDATE machines SET lifecycle='revoked'")
	if _, err := p.wire.Recv(); status.Code(err) != codes.Aborted {
		t.Fatalf("revoked machine %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='revoked'")
	reject(hello(), codes.Unauthenticated)
}

func TestLeaseExpiry(t *testing.T) {
	f := newFixture(t)
	api := New(f.db, random(16), nil, 100*time.Millisecond, 600*time.Millisecond)
	p := f.open(api, 1)
	p.heartbeat(42)
	// A report or heartbeat cannot revive a session expired in the database.
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)")
	_ = p.wire.Send(&pb.NodeFrame{Session: p.session, Body: &pb.NodeFrame_Heartbeat{Heartbeat: &pb.Heartbeat{Nonce: 43}}})
	if _, err := p.wire.Recv(); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("late heartbeat %v", err)
	}
	p = f.open(api, 2)
	if _, err := p.wire.Recv(); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("idle session %v", err)
	}
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='unknown' AND session_epoch=2")
	p = f.open(api, 3)
	f.exec("UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6)")
	if _, err := p.wire.Recv(); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("expired credential %v", err)
	}
	stream := f.dial(api)
	must(t, stream.Send(hello()))
	if _, err := stream.Recv(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired hello %v", err)
	}
	f.count(0, "SELECT COUNT(*) FROM machine_sessions")
}

func nextInstruction(s *Service, f *fixture, c *session) (*pb.Instruction, error) {
	frame, err := s.nextTask(f.ctx, c)
	return frame.GetInstruction(), err
}

func TestIdleSessionPollsOnceAndFencesStaleOwners(t *testing.T) {
	f := newFixture(t)
	f.db.SetMaxOpenConns(1)
	s := NewWithSecret(f.db, random(16), nil, time.Second, 20*time.Second, random(32))
	c, err := s.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	c.cdn, c.routing, c.forwardProxy, c.singbox = true, true, true, true
	questions := func() int {
		var name string
		var n int
		must(t, f.db.QueryRowContext(f.ctx, "SHOW SESSION STATUS LIKE 'Questions'").Scan(&name, &n))
		return n
	}
	before := questions()
	frame, err := s.nextTask(f.ctx, c)
	must(t, err)
	// Count the second SHOW itself. No transaction or per-module read.
	if got := questions() - before; frame != nil || got != 2 {
		t.Fatalf("idle poll returned %v and ran %d statements", frame, got-1)
	}
	expired := f.queue()
	f.exec("UPDATE jobs SET deadline=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE id=?", expired.JobId)
	frame, err = s.nextTask(f.ctx, c)
	must(t, err)
	if frame != nil {
		t.Fatal("expired probe dispatched")
	}
	f.count(1, "SELECT COUNT(*) FROM jobs WHERE id=? AND state='cancelled'", expired.JobId)
	other, err := s.acquire(f.ctx, f.machine, f.cert)
	must(t, err)
	f.queue()
	if frame, err := s.nextTask(f.ctx, c); frame != nil || !errors.Is(err, errStale) {
		t.Fatalf("replaced session returned %v, %v", frame, err)
	}
	f.exec("UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6) WHERE machine_id=?", f.machine)
	if frame, err := s.nextTask(f.ctx, other); frame != nil || !errors.Is(err, errExpired) {
		t.Fatalf("expired session returned %v, %v", frame, err)
	}
}
