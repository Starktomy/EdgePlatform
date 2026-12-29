package machineauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"os"
	"sync"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	pb "edge.local/platform/contracts/gen/control/v1"
	"github.com/go-sql-driver/mysql"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

func machineDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.ParseTime = true
	cfg.Net = "unix"
	cfg.User = "root"
	cfg.Addr = socket
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	check(t, err)
	t.Cleanup(func() { admin.Close() })
	cfg.DBName = "machineauth_test_" + hex.EncodeToString(random(12))
	_, err = admin.Exec("CREATE DATABASE " + cfg.DBName)
	check(t, err)
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + cfg.DBName); err != nil {
			t.Error(err)
		}
	})
	cfg.MultiStatements = true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	check(t, err)
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

type fixture struct {
	*Service
	ctx       context.Context
	t         *testing.T
	id, token []byte
}

func (f *fixture) run(q string, args ...any) {
	f.t.Helper()
	_, err := f.db.ExecContext(f.ctx, q, args...)
	check(f.t, err)
}
func (f *fixture) count(want int, q string, args ...any) {
	f.t.Helper()
	var n int
	check(f.t, f.db.QueryRowContext(f.ctx, q, args...).Scan(&n))
	if n != want {
		f.t.Fatalf("got %d rows, expected %d for %s", n, want, q)
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	ca, signer := testCA(t, 48*time.Hour)
	s := New(machineDB(t), ca, signer, []string{"first.test:443", "second.test:443"})
	f := &fixture{Service: s, t: t, ctx: ctx, id: random(16), token: random(32)}
	org := random(16)
	f.run("INSERT INTO organizations(id,name) VALUES(?,'test')", org)
	f.run(`INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'node','test','created',1,'[]')`, f.id, org)
	digest := sha256.Sum256(f.token)
	f.run("INSERT INTO enrollments(token_digest,machine_id,expires_at) VALUES(?,?,UTC_TIMESTAMP(6)+INTERVAL 10 MINUTE)", digest[:], f.id)
	return f
}

func (f *fixture) concurrent(call func() (*pb.Certificate, error)) *x509.Certificate {
	f.t.Helper()
	const n = 6
	var wg sync.WaitGroup
	var results [n]*pb.Certificate
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := call()
			if err != nil {
				f.t.Error(err)
				return
			}
			results[i] = out
		}()
	}
	wg.Wait()
	if f.t.Failed() {
		f.t.FailNow()
	}
	first := results[0]
	for _, r := range results[1:] {
		if !proto.Equal(first, r) {
			f.t.Fatal("retry returned a different credential")
		}
	}
	if !bytes.Equal(first.MachineId, f.id) || len(first.CertificateChainDer) != 1 || len(first.Endpoints) != 2 {
		f.t.Fatal("invalid credential response")
	}
	peer, err := x509.ParseCertificate(first.CertificateChainDer[0])
	check(f.t, err)
	if peer.NotAfter.Sub(peer.NotBefore) != 24*time.Hour || first.RenewAfterUnix != peer.NotBefore.Add(12*time.Hour).Unix() {
		f.t.Fatal("incorrect certificate lifetime")
	}
	got, err := f.Authenticate(f.ctx, peer)
	check(f.t, err)
	if !bytes.Equal(got, f.id) {
		f.t.Fatal("unexpected machine identity")
	}
	return peer
}

func TestMachineEnrollmentAndRotation(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	key := testKey()
	in := enrollment(t, f.token, random(16), key)
	_, err := f.Enroll(ctx, enrollment(t, random(32), in.EnrollmentId, key))
	wantCode(t, err, codes.Unauthenticated)
	// A failure after credential creation cannot leave a consumed token.
	f.run("CREATE TRIGGER fail_audit BEFORE INSERT ON platform_audit FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='private'")
	_, err = f.Enroll(ctx, in)
	wantCode(t, err, codes.Unavailable)
	if err.Error() != unavailable.Error() {
		t.Fatal("database detail leaked")
	}
	f.count(0, "SELECT COUNT(*) FROM machine_credentials")
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='created'")
	f.count(1, "SELECT COUNT(*) FROM enrollments WHERE consumed_at IS NULL")
	f.run("DROP TRIGGER fail_audit")

	parent := f.concurrent(func() (*pb.Certificate, error) { return f.Enroll(ctx, in) })
	parentHash := sha256.Sum256(parent.Raw)
	f.count(1, "SELECT COUNT(*) FROM machines WHERE lifecycle='enrolled' AND auth_epoch=1")
	f.count(1, "SELECT COUNT(*) FROM enrollments WHERE consumed_at IS NOT NULL AND certificate_ref=?", parentHash[:])
	f.count(1, "SELECT COUNT(*) FROM machine_credentials")
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='machine.enrolled' AND request_id=? AND after_digest=?", in.EnrollmentId, parentHash[:])
	_, err = f.Enroll(ctx, enrollment(t, f.token, random(16), key))
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Enroll(ctx, enrollment(t, f.token, in.EnrollmentId, testKey()))
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Renew(ctx, parent, &pb.Renewal{RequestId: random(16), CsrDer: in.CsrDer})
	wantCode(t, err, codes.InvalidArgument)
	csr := testCSR(t, testKey())
	_, err = f.Renew(ctx, parent, &pb.Renewal{RequestId: in.EnrollmentId, CsrDer: csr})
	wantCode(t, err, codes.AlreadyExists)

	renew := &pb.Renewal{RequestId: random(16), CsrDer: csr}
	child := f.concurrent(func() (*pb.Certificate, error) { return f.Renew(ctx, parent, renew) })
	childHash := sha256.Sum256(child.Raw)
	f.count(2, "SELECT COUNT(*) FROM machine_credentials")
	f.count(1, `SELECT COUNT(*) FROM machine_credentials WHERE cert_digest=?
 AND expires_at>UTC_TIMESTAMP(6) AND expires_at<=UTC_TIMESTAMP(6)+INTERVAL 5 MINUTE`, parentHash[:])
	f.count(1, "SELECT COUNT(*) FROM machine_credentials WHERE cert_digest=? AND parent_digest=?", childHash[:], parentHash[:])
	f.count(1, "SELECT COUNT(*) FROM platform_audit WHERE action='machine.renewed' AND before_digest=? AND after_digest=?", parentHash[:], childHash[:])
	_, err = f.Enroll(ctx, in)
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Renew(ctx, parent, &pb.Renewal{RequestId: random(16), CsrDer: csr})
	wantCode(t, err, codes.AlreadyExists)
	_, err = f.Renew(ctx, parent, &pb.Renewal{RequestId: renew.RequestId, CsrDer: testCSR(t, testKey())})
	wantCode(t, err, codes.AlreadyExists)
	// A new credential cannot reinstall a historical key.
	_, err = f.Renew(ctx, child, &pb.Renewal{RequestId: random(16), CsrDer: in.CsrDer})
	wantCode(t, err, codes.InvalidArgument)
	f.run("UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6) WHERE cert_digest=?", parentHash[:])
	_, err = f.Authenticate(ctx, parent)
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Renew(ctx, parent, renew)
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Authenticate(ctx, child)
	check(t, err)
}

func TestMachineRevocation(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	in := enrollment(t, f.token, random(16), testKey())
	first := f.concurrent(func() (*pb.Certificate, error) { return f.Enroll(ctx, in) })
	renew := &pb.Renewal{RequestId: random(16), CsrDer: testCSR(t, testKey())}
	for _, state := range []string{"online", "unknown", "draining", "enrolled"} {
		f.run("UPDATE machines SET lifecycle=?", state)
		_, err := f.Authenticate(ctx, first)
		check(t, err)
	}
	rejected := func() {
		t.Helper()
		_, err := f.Authenticate(ctx, first)
		wantCode(t, err, codes.Unauthenticated)
		_, err = f.Enroll(ctx, in)
		wantCode(t, err, codes.Unauthenticated)
		_, err = f.Renew(ctx, first, renew)
		wantCode(t, err, codes.Unauthenticated)
	}
	f.run("UPDATE machines SET auth_epoch=2")
	rejected()
	f.run("UPDATE machines SET auth_epoch=1,lifecycle='revoked'")
	rejected()
	f.run("UPDATE machines SET lifecycle='enrolled'")
	f.run("UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6)")
	rejected()
	f.run("UPDATE machine_credentials SET revoked_at=NULL")
	f.run("UPDATE enrollments SET expires_at=UTC_TIMESTAMP(6)")
	_, err := f.Enroll(ctx, in)
	wantCode(t, err, codes.Unauthenticated)
	child := f.concurrent(func() (*pb.Certificate, error) { return f.Renew(ctx, first, renew) })
	f.run("UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6) WHERE parent_digest IS NOT NULL")
	_, err = f.Authenticate(ctx, child)
	wantCode(t, err, codes.Unauthenticated)
	_, err = f.Renew(ctx, first, renew)
	wantCode(t, err, codes.Unauthenticated)
	f.count(2, "SELECT COUNT(*) FROM machine_credentials")
}

// Competing identities must never split a single token or a single parent.
func TestMachineCompetingRequests(t *testing.T) {
	f := newFixture(t)
	ctx := f.ctx
	oneWinner := func(failCode codes.Code, call func(int) (*pb.Certificate, error)) *x509.Certificate {
		t.Helper()
		var result [2]*pb.Certificate
		var errs [2]error
		var wg sync.WaitGroup
		for i := range result {
			wg.Add(1)
			go func() {
				defer wg.Done()
				result[i], errs[i] = call(i)
			}()
		}
		wg.Wait()
		winner := 0
		if errs[0] != nil {
			winner = 1
		}
		check(t, errs[winner])
		wantCode(t, errs[1-winner], failCode)
		if result[1-winner] != nil {
			t.Fatal("competing identity received a credential")
		}
		retry, err := call(winner)
		check(t, err)
		if !proto.Equal(retry, result[winner]) {
			t.Fatal("winning identity could not recover its credential")
		}
		c, err := x509.ParseCertificate(retry.CertificateChainDer[0])
		check(t, err)
		return c
	}

	requests := [2]*pb.Enrollment{enrollment(t, f.token, random(16), testKey()), enrollment(t, f.token, random(16), testKey())}
	f.run("UPDATE enrollments SET expires_at=UTC_TIMESTAMP(6)")
	_, err := f.Enroll(ctx, requests[0])
	wantCode(t, err, codes.Unauthenticated)
	f.run("UPDATE enrollments SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 10 MINUTE")
	parent := oneWinner(codes.Unauthenticated, func(i int) (*pb.Certificate, error) { return f.Enroll(ctx, requests[i]) })
	f.count(1, "SELECT COUNT(*) FROM machine_credentials")
	renewals := [2]*pb.Renewal{
		{RequestId: random(16), CsrDer: testCSR(t, testKey())},
		{RequestId: random(16), CsrDer: testCSR(t, testKey())},
	}
	next := oneWinner(codes.AlreadyExists, func(i int) (*pb.Certificate, error) { return f.Renew(ctx, parent, renewals[i]) })
	f.count(1, "SELECT COUNT(*) FROM machine_credentials WHERE parent_digest IS NOT NULL")
	f.count(2, "SELECT COUNT(*) FROM platform_audit")
	_, err = f.Authenticate(ctx, next)
	check(t, err)
}
