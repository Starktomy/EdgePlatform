package routing

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

type routingFixture struct {
	t                            *testing.T
	ctx                          context.Context
	db                           *sql.DB
	svc                          *Service
	org, machine                 []byte
	author, reviewer1, reviewer2 string
}

func newRoutingFixture(t *testing.T) *routingFixture {
	t.Helper()
	socket := os.Getenv("EDGE_ROUTING_TEST_SOCKET")
	if socket == "" {
		socket = os.Getenv("EDGE_FLEET_TEST_SOCKET")
	}
	if socket == "" {
		t.Skip("set EDGE_ROUTING_TEST_SOCKET to a disposable MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.Timeout = "unix", socket, "root", 3*time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	name := "edge_routing_" + hex.EncodeToString(randomTestBytes(16))
	if _, err = admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName, cfg.MultiStatements, cfg.ParseTime = name, true, true
	cfg.Params = map[string]string{"time_zone": "'+00:00'"}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	if err = migrations.Apply(ctx, db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	org, machine := randomTestBytes(16), randomTestBytes(16)
	if _, err = db.ExecContext(ctx, `INSERT INTO organizations(id,name) VALUES(?,'routing')`, org); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'router-one','test','online',1,'[]')`, machine, org); err != nil {
		t.Fatal(err)
	}
	svc, err := New(db, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := &routingFixture{t: t, ctx: ctx, db: db, svc: svc, org: org, machine: machine}
	f.author, f.reviewer1, f.reviewer2 = f.staff("author"), f.staff("one"), f.staff("two")
	return f
}

func randomTestBytes(n int) []byte { raw := make([]byte, n); _, _ = rand.Read(raw); return raw }

func (f *routingFixture) staff(label string) string {
	f.t.Helper()
	id := randomTestBytes(16)
	_, err := f.db.ExecContext(f.ctx, `INSERT INTO identities(id,audience,email_key,password_hash,auth_epoch,state)
 VALUES(?,'staff',?,X'00',1,'active')`, id, []byte(label+"@routing.test"))
	if err != nil {
		f.t.Fatal(err)
	}
	_, err = f.db.ExecContext(f.ctx, `INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id)
 VALUES(?,?,'staff','network',UNHEX(REPEAT('00',16)))`, randomTestBytes(16), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return hex.EncodeToString(id)
}

func (f *routingFixture) authorize(prefix string, asn uint32) {
	f.t.Helper()
	if _, err := f.svc.AuthorizePrefix(f.ctx, f.reviewer1, PrefixAuthorizationInput{
		Prefix: prefix, OriginASN: asn, MaxLen: map[bool]uint32{true: 128, false: 32}[strings.Contains(prefix, ":")],
		Purpose: "integration-test", ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		f.t.Fatal(err)
	}
}

func routingConfig() Config {
	return Config{Enabled: true, BGPEnabled: true, LocalASN: 64512, RouterID: "192.0.2.1", FIBMode: "filtered",
		OriginPrefixes: []string{"2001:db8:100::/48"}, Peers: []PeerConfig{{
			PeerASN: 64513, LocalIP: "2001:db8:2::1", PeerIP: "2001:db8:2::2", Multihop: 2, MaxPrefixes: 100000,
			Password: "integration-secret", ImportPrefixes: []string{"2001:db8::/32"}, BFD: true,
		}}}
}

func (f *routingFixture) approvedChange(machine []byte, config Config, key string) Change {
	f.t.Helper()
	change, err := f.svc.CreateChange(WithRequestID(f.ctx, hex.EncodeToString(randomTestBytes(16))), f.author, key,
		hex.EncodeToString(machine), config, time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err = f.svc.ApproveChange(f.ctx, f.reviewer1, change.ID, change.Digest, "approve", "reviewed"); err != nil {
		f.t.Fatal(err)
	}
	change, err = f.svc.ApproveChange(f.ctx, f.reviewer2, change.ID, change.Digest, "approve", "reviewed")
	if err != nil || change.State != "approved" || change.ApprovalCount != 2 {
		f.t.Fatalf("approve = %+v, %v", change, err)
	}
	return change
}

func TestRoutingChangeApprovalPublishAndRollback(t *testing.T) {
	f := newRoutingFixture(t)
	f.authorize("2001:db8:100::/48", 64512)
	config := routingConfig()
	change, err := f.svc.CreateChange(WithRequestID(f.ctx, hex.EncodeToString(randomTestBytes(16))), f.author,
		"change-one", hex.EncodeToString(f.machine), config, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if change.State != "planned" || change.ApprovalCount != 0 || change.PlanID == "" || change.Config.Enabled != true {
		t.Fatalf("change = %+v", change)
	}
	encoded, _ := json.Marshal(change)
	if bytes.Contains(encoded, []byte("integration-secret")) {
		t.Fatal("password leaked in change response")
	}
	replay, err := f.svc.CreateChange(f.ctx, f.author, "change-one", hex.EncodeToString(f.machine), config, time.Hour)
	if err != nil || replay.ID != change.ID {
		t.Fatalf("idempotent change = %+v, %v", replay, err)
	}
	if _, err = f.svc.ApproveChange(f.ctx, f.author, change.ID, change.Digest, "approve", "reviewed"); !errors.Is(err, ErrConflict) {
		t.Fatalf("author self approval: %v", err)
	}
	first, err := f.svc.ApproveChange(f.ctx, f.reviewer1, change.ID, change.Digest, "approve", "reviewed")
	if err != nil || first.State != "planned" || first.ApprovalCount != 1 {
		t.Fatalf("first approval = %+v, %v", first, err)
	}
	replay, err = f.svc.ApproveChange(f.ctx, f.reviewer1, change.ID, change.Digest, "approve", "reviewed")
	if err != nil || replay.ApprovalCount != 1 {
		t.Fatalf("approval replay = %+v, %v", replay, err)
	}
	approved, err := f.svc.ApproveChange(f.ctx, f.reviewer2, change.ID, change.Digest, "approve", "reviewed")
	if err != nil || approved.State != "approved" || approved.ApprovalCount != 2 {
		t.Fatalf("second approval = %+v, %v", approved, err)
	}
	status, err := f.svc.PublishRelease(WithRequestID(f.ctx, hex.EncodeToString(randomTestBytes(16))), f.reviewer1,
		"release-one", change.ID, ReleaseInput{Digest: change.Digest, ExpiresInSeconds: 300})
	if err != nil || status.State != "pending" || status.Revision != "1" || status.OperationID == "" {
		t.Fatalf("release = %+v, %v", status, err)
	}
	replayed, err := f.svc.PublishRelease(f.ctx, f.reviewer1, "release-one", change.ID,
		ReleaseInput{Digest: change.Digest, ExpiresInSeconds: 300})
	if err != nil || replayed != status || replayed.ChangeID != change.ID {
		t.Fatalf("replayed release = %+v, want %+v, %v", replayed, status, err)
	}
	latest, err := f.svc.LatestRelease(f.ctx, f.author, change.MachineID)
	if err != nil || latest != status {
		t.Fatalf("latest release = %+v, want %+v, %v", latest, status, err)
	}
	history, err := f.svc.ListReleases(f.ctx, f.author, change.MachineID)
	if err != nil || len(history) != 1 || history[0] != status {
		t.Fatalf("release history = %+v, want %+v, %v", history, status, err)
	}
	var sealed []byte
	if err = f.db.QueryRowContext(f.ctx, `SELECT sealed_artifact FROM routing_releases WHERE operation_id=UNHEX(?)`, status.OperationID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 0 {
		t.Fatal("release stored plaintext or early device envelope")
	}
	var planID []byte
	if err = f.db.QueryRowContext(f.ctx, `SELECT plan_id FROM routing_plan_specs WHERE change_id=UNHEX(?)`, change.ID).Scan(&planID); err != nil {
		t.Fatal(err)
	}
	tx, err := f.svc.begin(f.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	plan, err := f.svc.buildPlanTx(f.ctx, tx, planID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.LocalAsn != 64512 || len(plan.Peers) != 1 || plan.Peers[0].Password != "integration-secret" || !plan.Peers[0].Bfd ||
		len(plan.OriginPrefixes) != 1 || plan.OriginPrefixes[0] != "2001:db8:100::/48" {
		t.Fatalf("compiled plan = %+v", plan)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer2, "release-again", change.ID, ReleaseInput{Digest: change.Digest, ExpiresInSeconds: 300}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate publish = %v", err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE routing_releases SET verified=1,receipt_id=?,executed_under_epoch=1,received_at=UTC_TIMESTAMP(6) WHERE operation_id=UNHEX(?)`,
		randomTestBytes(16), status.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE change_sets SET state='committed' WHERE id=UNHEX(?)`, change.ID); err != nil {
		t.Fatal(err)
	}
	rollback, err := f.svc.Rollback(f.ctx, f.reviewer1, "rollback-one", change.ID, "1", "restore previous", time.Hour)
	if err != nil || rollback.ID == "" || rollback.State != "planned" {
		t.Fatalf("rollback = %+v, %v", rollback, err)
	}
}

func TestRoutingHealthRequiresCurrentSessionAndWorkerProbe(t *testing.T) {
	f := newRoutingFixture(t)
	f.authorize("2001:db8:100::/48", 64512)
	change := f.approvedChange(f.machine, routingConfig(), "health")
	release, err := f.svc.PublishRelease(f.ctx, f.reviewer1, "publish", change.ID, ReleaseInput{Digest: change.Digest})
	if err != nil {
		t.Fatal(err)
	}
	exec := func(query string, params ...any) {
		t.Helper()
		if _, err := f.db.ExecContext(f.ctx, query, params...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE routing_releases SET verified=1,receipt_id=?,executed_under_epoch=1,received_at=UTC_TIMESTAMP(6)
 WHERE operation_id=UNHEX(?)`, randomTestBytes(16), release.OperationID)
	exec("UPDATE assignments SET state='active', active_rev=desired_rev, active_digest=?", randomTestBytes(32))
	exec("UPDATE machines SET session_epoch=2")
	exec(`INSERT INTO machine_credentials(cert_digest,machine_id,public_key_digest,leaf_der,request_id,request_digest,auth_epoch,expires_at)
 VALUES(?,?,?,X'01',?,?,1,UTC_TIMESTAMP(6)+INTERVAL 1 HOUR)`, randomTestBytes(32), f.machine, randomTestBytes(32), randomTestBytes(16), randomTestBytes(32))
	exec(`INSERT INTO machine_sessions(machine_id,session_id,epoch,owner_api,cert_digest,lease_until)
 SELECT machine_id,?,2,?,cert_digest,UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE FROM machine_credentials`, randomTestBytes(16), randomTestBytes(16))
	probe := time.Now().UTC().Truncate(time.Millisecond)
	exec(`INSERT INTO machine_worker_health(machine_id,module,reachable,ready,build_id,features,active_resource_id,
 active_assignment_id,active_revision,active_digest,reason_code,last_probe_unix_ms,updated_at)
 SELECT machine_id,2,1,1,'edge-router','[]',resource_id,id,active_rev,active_digest,'',?,UTC_TIMESTAMP(6) FROM assignments`, probe.UnixMilli())
	exec(`INSERT INTO route_observations(id,peer_id,sampled_at,state,accepted_count,exported_count,fib_count)
 SELECT ?,id,?,'established',30,2,20 FROM bgp_peers`, randomTestBytes(16), probe)
	exec(`INSERT INTO routing_fib_observations(id,machine_id,assignment_id,revision,sampled_at,bird_count,kernel_count,multipath_count)
 SELECT ?,machine_id,id,active_rev,?,20,20,1 FROM assignments`, randomTestBytes(16), probe)

	check := func(lifecycle string, reachable, ready, established bool) {
		t.Helper()
		items, err := f.svc.Health(f.ctx, f.author)
		if err != nil || len(items) != 1 {
			t.Fatalf("health: %+v, %v", items, err)
		}
		h := items[0]
		if h.Lifecycle != lifecycle || h.WorkerReachable != reachable || h.WorkerReady != ready ||
			!h.Verified || h.ReleaseRevision != release.Revision || h.ReleaseState != "verified" ||
			h.ObservedAt == "" || len(h.Peers) != 1 || h.Peers[0].SampledAt == "" {
			t.Fatalf("health for %q, reachable=%t ready=%t: %+v", lifecycle, reachable, ready, h)
		}
		peer := h.Peers[0]
		if established {
			if peer.State != "established" || peer.AcceptedCount != 30 || peer.ExportedCount != 2 || peer.FIBCount != 20 || h.FIBCount != 20 ||
				peer.KernelFIBCount != 20 || peer.MultipathRouteCount != 1 || h.KernelFIBCount != 20 || h.MultipathRoutes != 1 || h.FIBMismatch {
				t.Fatalf("missing current observation: %+v", h)
			}
		} else if peer.State != "unknown" || peer.AcceptedCount != 0 || peer.ExportedCount != 0 || peer.FIBCount != 0 || h.FIBCount != 0 {
			t.Fatalf("stale observation reported as current: %+v", h)
		}
	}
	check("online", true, true, true)
	for _, tc := range []struct{ invalidate, restore string }{
		{"UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)", "UPDATE machine_sessions SET lease_until=UTC_TIMESTAMP(6)+INTERVAL 1 MINUTE"},
		{"UPDATE machine_sessions SET epoch=1", "UPDATE machine_sessions SET epoch=2"},
		{"UPDATE machine_credentials SET auth_epoch=2", "UPDATE machine_credentials SET auth_epoch=1"},
		{"UPDATE machine_credentials SET revoked_at=UTC_TIMESTAMP(6)", "UPDATE machine_credentials SET revoked_at=NULL"},
		{"UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6)", "UPDATE machine_credentials SET expires_at=UTC_TIMESTAMP(6)+INTERVAL 1 HOUR"},
	} {
		exec(tc.invalidate)
		check("unknown", false, false, false)
		exec(tc.restore)
		check("online", true, true, true)
	}
	exec("UPDATE machine_worker_health SET updated_at=UTC_TIMESTAMP(6)-INTERVAL 2 MINUTE")
	check("online", false, false, false)
	exec("UPDATE machine_worker_health SET updated_at=UTC_TIMESTAMP(6),last_probe_unix_ms=last_probe_unix_ms-180000")
	check("online", false, false, false)
	exec("UPDATE machine_worker_health SET last_probe_unix_ms=?,active_revision=9", probe.UnixMilli())
	check("online", true, false, false)
	// A fresh worker probe lacking this peer cannot reuse a previous established sample.
	exec("UPDATE machine_worker_health SET active_revision=1,last_probe_unix_ms=last_probe_unix_ms+1")
	check("online", true, true, false)
	exec("UPDATE machine_worker_health SET last_probe_unix_ms=?", probe.UnixMilli())
	exec("DELETE FROM machine_sessions")
	check("unknown", false, false, false)
}

func TestRoutingWireGuardLinkCompilesIntoBothPlans(t *testing.T) {
	f := newRoutingFixture(t)
	second := randomTestBytes(16)
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'router-two','test','online',1,'[]')`, second, f.org); err != nil {
		t.Fatal(err)
	}
	f.authorize("2001:db8:100::/48", 64512)
	f.authorize("2001:db8:200::/48", 64512)
	leftConfig := routingConfig()
	rightConfig := routingConfig()
	rightConfig.Peers[0].LocalIP, rightConfig.Peers[0].PeerIP = "2001:db8:3::1", "2001:db8:3::2"
	rightConfig.OriginPrefixes = []string{"2001:db8:200::/48"}
	left, err := f.svc.CreateChange(f.ctx, f.author, "left", hex.EncodeToString(f.machine), leftConfig, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	right, err := f.svc.CreateChange(f.ctx, f.author, "right", hex.EncodeToString(second), rightConfig, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	link, err := f.svc.CreateLink(f.ctx, f.author, LinkInput{LeftPlan: left.PlanID, RightPlan: right.PlanID,
		LeftEndpointIP: "198.51.100.1", RightEndpointIP: "198.51.100.2", LeftPort: 51820, RightPort: 51821,
		LeftTunnel: "10.20.0.1/32", RightTunnel: "10.20.0.2/32",
		LeftAllowed: []string{"2001:db8:200::/48"}, RightAllowed: []string{"2001:db8:100::/48"}, MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	if link.ID == "" || link.Left.PublicKey == link.Right.PublicKey || len(link.Left.PublicKey) != 64 {
		t.Fatalf("link = %+v", link)
	}
	if _, err = f.svc.CreateLink(f.ctx, f.author, LinkInput{LeftPlan: left.PlanID, RightPlan: right.PlanID,
		LeftEndpointIP: "198.51.100.1", RightEndpointIP: "198.51.100.2", LeftPort: 51820, RightPort: 51821,
		LeftTunnel: "10.20.0.1/32", RightTunnel: "10.20.0.2/32", LeftAllowed: []string{"2001:db8:200::/48"},
		RightAllowed: []string{"2001:db8:100::/48"}, MTU: 1400}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate link = %v", err)
	}
	list, err := f.svc.ListTopology(f.ctx, f.author)
	if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0], link) || link.Left.ChangeID == "" || link.Right.Digest == "" {
		t.Fatalf("topology = %+v, %v", list, err)
	}
	for _, original := range []Change{left, right} {
		current, err := f.svc.GetChange(f.ctx, f.author, original.ID)
		if err != nil || current.Digest == original.Digest {
			t.Fatalf("link did not change approval digest: %v", err)
		}
		if _, err = f.svc.ApproveChange(f.ctx, f.reviewer1, original.ID, original.Digest, "approve", "old"); !errors.Is(err, ErrConflict) {
			t.Fatalf("stale approval: %v", err)
		}
		for _, reviewer := range []string{f.reviewer1, f.reviewer2} {
			if _, err = f.svc.ApproveChange(f.ctx, reviewer, current.ID, current.Digest, "approve", "approved"); err != nil {
				t.Fatal(err)
			}
		}
	}
	current, err := f.svc.GetChange(f.ctx, f.author, left.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "linked-release", left.ID, ReleaseInput{Digest: current.Digest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("single endpoint publish allowed: %v", err)
	}
	peer, err := f.svc.GetChange(f.ctx, f.author, right.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishLinkedRelease(f.ctx, f.reviewer1, "linked-release", left.ID, current.Digest,
		map[string]string{right.ID: peer.Digest}, time.Minute); err != nil {
		t.Fatal(err)
	}
	tx, err := f.svc.begin(f.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = f.db.ExecContext(f.ctx, "UPDATE routing_releases SET verified=1 WHERE change_id=UNHEX(?)", left.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.Rollback(f.ctx, f.reviewer1, "rollback-linked", left.ID, "1", "restore pair", time.Hour); !errors.Is(err, ErrLinkedRollback) {
		t.Fatalf("single-ended rollback: %v", err)
	}
	planID, _ := hex.DecodeString(link.Left.PlanID)
	plan, err := f.svc.buildPlanTx(f.ctx, tx, planID)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Links) != 1 || len(plan.Links[0].PrivateKey) != 32 || plan.Links[0].Mtu != 1400 ||
		plan.Links[0].EndpointPort != link.Right.EndpointPort || plan.Links[0].ListenPort != link.Left.EndpointPort || len(plan.Links[0].PeerTunnelIp) != 4 || len(plan.Links[0].AllowedPrefixes) != len(link.Left.AllowedPrefixes) ||
		plan.Links[0].AllowedPrefixes[0] != link.Left.AllowedPrefixes[0] || len(plan.Intent.EnabledWireguardLinks) != 1 ||
		!bytes.Equal(plan.Links[0].PeerPublicKey, mustHex(link.Right.PublicKey)) {
		t.Fatalf("compiled link = %+v", plan.Links)
	}
}

func TestRoutingLinkedPublishAndRollbackAtomically(t *testing.T) {
	f := newRoutingFixture(t)
	second := randomTestBytes(16)
	if _, err := f.db.ExecContext(f.ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,'router-pair','test','online',1,'[]')`, second, f.org); err != nil {
		t.Fatal(err)
	}
	f.authorize("2001:db8:100::/48", 64512)
	f.authorize("2001:db8:200::/48", 64512)
	leftConfig, rightConfig := routingConfig(), routingConfig()
	leftConfig.ECMP, leftConfig.ECMPMaxPaths = true, 4
	leftConfig.RPKIEnabled, rightConfig.RPKIEnabled = true, true
	leftConfig.RPKIServers = []string{"192.0.2.10:3323"}
	rightConfig.RPKIServers = []string{"192.0.2.10:3323"}
	rightConfig.Peers[0].LocalIP, rightConfig.Peers[0].PeerIP = "2001:db8:3::1", "2001:db8:3::2"
	rightConfig.OriginPrefixes = []string{"2001:db8:200::/48"}
	left, err := f.svc.CreateChange(f.ctx, f.author, "pair-left", hex.EncodeToString(f.machine), leftConfig, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	right, err := f.svc.CreateChange(f.ctx, f.author, "pair-right", hex.EncodeToString(second), rightConfig, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.CreateLink(f.ctx, f.author, LinkInput{LeftPlan: left.PlanID, RightPlan: right.PlanID,
		LeftEndpointIP: "198.51.100.1", RightEndpointIP: "198.51.100.2", LeftPort: 51820, RightPort: 51821,
		LeftTunnel: "10.20.0.1/32", RightTunnel: "10.20.0.2/32", LeftAllowed: []string{"2001:db8:200::/48"},
		RightAllowed: []string{"2001:db8:100::/48"}, MTU: 1400}); err != nil {
		t.Fatal(err)
	}
	approve := func(changeID string, reviewers ...string) Change {
		t.Helper()
		if len(reviewers) == 0 {
			reviewers = []string{f.reviewer1, f.reviewer2}
		}
		current, err := f.svc.GetChange(f.ctx, f.author, changeID)
		if err != nil {
			t.Fatal(err)
		}
		for _, reviewer := range reviewers {
			current, err = f.svc.ApproveChange(f.ctx, reviewer, changeID, current.Digest, "approve", "linked review")
			if err != nil {
				t.Fatal(err)
			}
		}
		if current.State != "approved" {
			t.Fatalf("approved state = %+v", current)
		}
		return current
	}
	left, right = approve(left.ID), approve(right.ID)
	released, err := f.svc.PublishLinkedRelease(f.ctx, f.reviewer1, "pair-publish", left.ID, left.Digest,
		map[string]string{right.ID: right.Digest}, time.Minute)
	if err != nil || len(released.Members) != 2 {
		t.Fatalf("linked release = %+v, %v", released, err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE routing_releases SET verified=1,receipt_id=?,executed_under_epoch=1,
 received_at=UTC_TIMESTAMP(6) WHERE change_id=UNHEX(?)`, randomTestBytes(16), left.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE routing_releases SET verified=1,receipt_id=?,executed_under_epoch=1,
 received_at=UTC_TIMESTAMP(6) WHERE change_id=UNHEX(?)`, randomTestBytes(16), right.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE change_sets SET state='committed' WHERE id IN (UNHEX(?),UNHEX(?))`, left.ID, right.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ExecContext(f.ctx, `UPDATE assignments assignment
 JOIN router_plans plan ON plan.assignment_id=assignment.id AND plan.revision=assignment.desired_rev
 SET assignment.state='active',assignment.active_rev=plan.revision,
	     assignment.active_digest=UNHEX(SHA2(LOWER(HEX(plan.id)),256))`); err != nil {
		t.Fatal(err)
	}
	rollback, err := f.svc.RollbackLinked(f.ctx, f.reviewer1, "pair-rollback", left.ID, "1", right.ID, "1",
		"restore linked pair", time.Hour)
	if err != nil || rollback.LinkID == "" || len(rollback.Changes) != 2 {
		t.Fatalf("linked rollback = %+v, %v", rollback, err)
	}
	replayed, err := f.svc.RollbackLinked(f.ctx, f.reviewer1, "pair-rollback", left.ID, "1", right.ID, "1",
		"restore linked pair", time.Hour)
	if err != nil || replayed.LinkID != rollback.LinkID || replayed.Changes[0].ID != rollback.Changes[0].ID || replayed.Changes[1].ID != rollback.Changes[1].ID {
		t.Fatalf("linked rollback replay = %+v, %v", replayed, err)
	}
	var links int
	if err = f.db.QueryRowContext(f.ctx, "SELECT COUNT(*) FROM backbone_links").Scan(&links); err != nil || links != 2 {
		t.Fatalf("backbone links = %d, %v", links, err)
	}
	firstDraft := approve(rollback.Changes[0].ID, f.author, f.reviewer2)
	secondDraft := approve(rollback.Changes[1].ID, f.author, f.reviewer2)
	if _, err = f.svc.PublishLinkedRelease(f.ctx, f.reviewer2, "pair-bad", firstDraft.ID, firstDraft.Digest,
		map[string]string{secondDraft.ID: strings.Repeat("0", 64)}, time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatalf("invalid linked publish = %v", err)
	}
	var prematurelyReleased int
	if err = f.db.QueryRowContext(f.ctx, `SELECT COUNT(*) FROM routing_releases WHERE change_id IN (UNHEX(?),UNHEX(?))`,
		firstDraft.ID, secondDraft.ID).Scan(&prematurelyReleased); err != nil || prematurelyReleased != 0 {
		t.Fatalf("partial linked publish releases = %d, %v", prematurelyReleased, err)
	}
	if _, err = f.svc.PublishLinkedRelease(f.ctx, f.reviewer2, "pair-bad", firstDraft.ID, firstDraft.Digest,
		map[string]string{secondDraft.ID: secondDraft.Digest}, time.Minute); err != nil {
		t.Fatalf("retry linked publish = %v", err)
	}
}

func TestExpiredChangesAndUndeliveredReleasesUnblockNextRevision(t *testing.T) {
	f := newRoutingFixture(t)
	f.authorize("2001:db8:100::/48", 64512)
	expired := f.approvedChange(f.machine, routingConfig(), "expired")
	if _, err := f.db.Exec("UPDATE change_sets SET expires_at=UTC_TIMESTAMP(6) WHERE id=UNHEX(?)", expired.ID); err != nil {
		t.Fatal(err)
	}
	change := f.approvedChange(f.machine, routingConfig(), "replacement")
	_, err := f.svc.PublishRelease(f.ctx, f.reviewer1, "pub", change.ID, ReleaseInput{Digest: change.Digest})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.PublishRelease(f.ctx, f.reviewer1, "pub", change.ID, ReleaseInput{Digest: strings.Repeat("0", 64)}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed digest replay: %v", err)
	}
	if _, err := f.db.Exec("UPDATE routing_releases SET expires_at=UTC_TIMESTAMP(6) WHERE change_id=UNHEX(?)", change.ID); err != nil {
		t.Fatal(err)
	}
	status, err := f.svc.LatestRelease(f.ctx, f.author, change.MachineID)
	if err != nil || status.State != "expired" || status.Pending {
		t.Fatalf("expired release: %+v, %v", status, err)
	}
	if next := f.approvedChange(f.machine, routingConfig(), "next"); next.Revision != "3" {
		t.Fatalf("next revision: %v", next.Revision)
	}
}

func TestImportAndExportPolicy(t *testing.T) {
	cfg := routingConfig()
	if _, summary, _, err := normalizeConfig(cfg); err != nil || len(summary.Peers[0].ExportPrefixes) != 0 {
		t.Fatalf("implicit peer export %v %v", summary, err)
	}
	cfg.Peers[0].ImportFullTable = true
	if _, _, _, err := normalizeConfig(cfg); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted conflicting import policies")
	}
	cfg.Peers[0].ImportPrefixes = nil
	if _, summary, _, err := normalizeConfig(cfg); err != nil || !summary.Peers[0].ImportFullTable {
		t.Fatalf("full table preview: %+v, %v", summary, err)
	}
	cfg.Peers[0].ExportPrefixes = []string{"2001:db8:100:1::/64"}
	if _, _, _, err := normalizeConfig(cfg); !errors.Is(err, ErrInvalid) {
		t.Fatal("export of a non-origin subnet was allowed")
	}
}

func TestDefaultImportRequiresExplicitFIBModeAndFamily(t *testing.T) {
	cfg := routingConfig()
	cfg.Peers[0].ImportPrefixes = []string{"::/0"}
	for _, mode := range []string{"none", "filtered", "full", "default"} {
		cfg.FIBMode = mode
		if _, _, _, err := normalizeConfig(cfg); (err == nil) != (mode == "default") {
			t.Fatalf("unexpected default route handling for %s: %v", mode, err)
		}
	}
	cfg.Peers[0].ImportFullTable = true
	if _, _, _, err := normalizeConfig(cfg); err == nil {
		t.Fatal("ambiguous default policy")
	}
	cfg.Peers[0].ImportFullTable = false
	for _, bad := range []string{"0.0.0.0/0", "::/1", "2001:db8::/0"} {
		cfg.Peers[0].ImportPrefixes = []string{bad}
		if _, _, _, err := normalizeConfig(cfg); err == nil {
			t.Fatalf("accepted invalid prefix %s", bad)
		}
	}
	cfg.Peers[0].ImportPrefixes = nil
	cfg.OriginPrefixes = []string{"::/0"}
	if _, _, _, err := normalizeConfig(cfg); err == nil {
		t.Fatal("originated a default")
	}
}

func TestLinkedReleaseFromLeafRequiresEntireComponent(t *testing.T) {
	f := newRoutingFixture(t)
	f.authorize("2001:db8:100::/48", 64512)
	var changes []Change
	for _, name := range []string{"leaf", "middle", "remote"} {
		id := randomTestBytes(16)
		if _, err := f.db.ExecContext(f.ctx, `INSERT INTO machines(id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,?,?,'test','online',1,'[]')`, id, f.org, name); err != nil {
			t.Fatal(err)
		}
		change, err := f.svc.CreateChange(f.ctx, f.author, "create-"+name, hex.EncodeToString(id), routingConfig(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, change)
	}
	for i, network := range []string{"10.20.0.", "10.21.0."} {
		_, err := f.svc.CreateLink(f.ctx, f.author, LinkInput{LeftPlan: changes[i].PlanID, RightPlan: changes[i+1].PlanID,
			LeftEndpointIP: "198.51.100.1", RightEndpointIP: "198.51.100.2", LeftPort: 51820, RightPort: 51821,
			LeftTunnel: network + "1/32", RightTunnel: network + "2/32", LeftAllowed: []string{"2001:db8:200::/48"},
			RightAllowed: []string{"2001:db8:100::/48"}, MTU: 1400})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i, change := range changes {
		refreshed, err := f.svc.GetChange(f.ctx, f.author, change.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, reviewer := range []string{f.reviewer1, f.reviewer2} {
			if _, err = f.svc.ApproveChange(f.ctx, reviewer, change.ID, refreshed.Digest, "approve", "component"); err != nil {
				t.Fatal(err)
			}
		}
		changes[i] = refreshed
	}
	publish := func(peers map[string]string) (LinkedRelease, error) {
		return f.svc.PublishLinkedRelease(f.ctx, f.reviewer1, "from-leaf", changes[0].ID, changes[0].Digest, peers, time.Minute)
	}
	peers := map[string]string{changes[1].ID: changes[1].Digest}
	if _, err := publish(peers); !errors.Is(err, ErrConflict) {
		t.Fatalf("incomplete topology returned %v", err)
	}
	peers[changes[2].ID] = changes[2].Digest
	if result, err := publish(peers); err != nil || len(result.Members) != 3 {
		t.Fatalf("full topology returned %d members, %v", len(result.Members), err)
	}
}

func TestReleaseRequiresTwoCurrentlyAuthorizedReviewers(t *testing.T) {
	for _, revoke := range []string{
		"UPDATE staff_roles SET valid_until=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE identity_id=UNHEX(?)",
		"DELETE FROM staff_roles WHERE identity_id=UNHEX(?)",
		"UPDATE identities SET state='suspended' WHERE id=UNHEX(?)",
	} {
		f := newRoutingFixture(t)
		f.authorize("2001:db8:100::/48", 64512)
		change := f.approvedChange(f.machine, routingConfig(), "quorum")
		if _, err := f.db.ExecContext(f.ctx, revoke, f.reviewer2); err != nil {
			t.Fatal(err)
		}
		publish := func() error {
			_, err := f.svc.PublishRelease(f.ctx, f.reviewer1, "publish", change.ID, ReleaseInput{Digest: change.Digest})
			return err
		}
		if err := publish(); !errors.Is(err, ErrConflict) {
			t.Fatalf("accepted stale reviewer: %v", err)
		}
		list, err := f.svc.ListChanges(f.ctx, f.author, "")
		if err != nil || len(list) != 1 || list[0].State != "planned" || list[0].ApprovalCount != 1 || len(list[0].Approvals) != 2 {
			t.Fatalf("expected one effective approval and two recorded decisions: %v", err)
		}
		review, err := f.svc.ApproveChange(f.ctx, f.staff("replacement"), change.ID, change.Digest, "approve", "rechecked")
		if err != nil || review.State != "approved" || review.ApprovalCount != 2 || len(review.Approvals) != 3 {
			t.Fatalf("replacement failed: %v", err)
		}
		if err := publish(); err != nil {
			t.Fatal(err)
		}
	}
}
