package fleet

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"sort"
	"testing"
	"time"

	"edge.local/platform/apps/api/internal/migrations"
	"github.com/go-sql-driver/mysql"
)

func fleetRandom(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func fleetTestDB(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.ParseTime = true
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	admin, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := "edge_fleet_" + hex.EncodeToString(fleetRandom(8))
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName, cfg.MultiStatements = name, true
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := migrations.Apply(t.Context(), db, "../../../../db/schema.sql"); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestMachineTelemetryInventoryAndCapacity(t *testing.T) {
	db := fleetTestDB(t)
	service := New(db)
	ctx := t.Context()
	machine := fleetRandom(16)
	machineHex := hex.EncodeToString(machine)
	_, err := db.ExecContext(ctx, `INSERT INTO machines
 (id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,UNHEX(?),'edge','local','online',1,?)`, machine, scope, `["cdn_https_v1","telemetry_v1"]`)
	if err != nil {
		t.Fatal(err)
	}
	boot := fleetRandom(16)
	_, err = db.ExecContext(ctx, `INSERT INTO machine_inventory
 (machine_id,boot_id,sequence,agent_version,hostname,os,arch,logical_cpus,cpu_model,
  memory_total_bytes,disk_total_bytes,sampled_at,received_at)
 VALUES(?,?,7,'edge-node/0.1','host-a','linux','amd64',8,'test cpu',1048576,2097152,
 UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, machine, boot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO capacity_samples
 (id,machine_id,sampled_at,cpu_millis,ram_bytes,disk_bytes,open_fds)
 VALUES(?,?,UTC_TIMESTAMP(6),1250,262144,524288,37)`, fleetRandom(16), machine)
	if err != nil {
		t.Fatal(err)
	}
	resource, assignment := fleetRandom(16), fleetRandom(16)
	_, err = db.ExecContext(ctx, `INSERT INTO machine_worker_health
 (machine_id,module,reachable,ready,build_id,features,active_resource_id,active_assignment_id,
  active_revision,active_digest,reason_code,last_probe_unix_ms,updated_at)
 VALUES(?,3,1,1,'edge-cdn-test',JSON_ARRAY('cdn_https_v1','http2'),?,?,5,?,'',UNIX_TIMESTAMP(NOW(3))*1000,UTC_TIMESTAMP(6)),
       (?,4,1,0,'forward-test',JSON_ARRAY('http','socks5'),NULL,NULL,NULL,NULL,'not_serving',UNIX_TIMESTAMP(NOW(3))*1000,UTC_TIMESTAMP(6))`,
		machine, resource, assignment, fleetRandom(32), machine)
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.Machine(ctx, machineHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Capabilities) != 2 || got.Capabilities[0] != "cdn_https_v1" || got.Inventory == nil ||
		got.Inventory.Hostname != "host-a" || got.Inventory.LogicalCPUs != 8 || got.Capacity == nil ||
		got.Capacity.CPUMillis != 1250 || got.Capacity.MemoryUsedBytes != 262144 || got.Capacity.OpenFDs != 37 ||
		len(got.Modules) != 2 || got.Modules[0].Module != "cdn" || !got.Modules[0].Reachable || !got.Modules[0].Ready ||
		got.Modules[0].BuildID != "edge-cdn-test" || len(got.Modules[0].Features) != 2 ||
		got.Modules[0].ActiveRevision != "5" || len(got.Modules[0].ActiveContentSHA256) != 64 ||
		got.Modules[1].Module != "proxy" || got.Modules[1].Ready || got.Modules[1].ReasonCode != "not_serving" {
		t.Fatalf("machine telemetry = %+v", got)
	}
	items, err := service.Machines(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Inventory == nil || items[0].Capacity == nil || items[0].ID != machineHex ||
		len(items[0].Modules) != 2 {
		t.Fatalf("machine list telemetry = %+v", items)
	}
}

func TestMachineWithoutTelemetryStaysCompatible(t *testing.T) {
	db := fleetTestDB(t)
	service := New(db)
	ctx := t.Context()
	machine := fleetRandom(16)
	_, err := db.ExecContext(ctx, `INSERT INTO machines
 (id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,UNHEX(?),'plain','local','created',1,'[]')`, machine, scope)
	if err != nil {
		t.Fatal(err)
	}
	got, err := service.Machine(ctx, hex.EncodeToString(machine))
	if err != nil {
		t.Fatal(err)
	}
	if got.Inventory != nil || got.Capacity != nil || got.Capabilities == nil || len(got.Capabilities) != 0 {
		t.Fatalf("legacy machine = %+v", got)
	}
}

func TestCDNMachinesFilterAndPage(t *testing.T) {
	db := fleetTestDB(t)
	service := New(db)
	ctx := t.Context()

	type seeded struct {
		name, lifecycle, capabilities string
		included                      bool
	}
	cases := []seeded{
		{"cdn-online", "online", `["cdn_https_v1","telemetry_v1"]`, true},
		{"cdn-created", "created", `["cdn_https_v1"]`, true},
		{"cdn-revoked", "revoked", `["cdn_https_v1"]`, false},
		{"proxy-only", "online", `["proxy_forward_v1"]`, false},
	}
	var included []string
	var telemetryMachine []byte
	for _, item := range cases {
		id := fleetRandom(16)
		if _, err := db.ExecContext(ctx, `INSERT INTO machines
 (id,org_id,name,fault_domain,lifecycle,auth_epoch,capabilities)
 VALUES(?,UNHEX(?),?, 'local',?,1,?)`, id, scope, item.name, item.lifecycle, item.capabilities); err != nil {
			t.Fatal(err)
		}
		if item.included {
			included = append(included, hex.EncodeToString(id))
			if item.name == "cdn-online" {
				telemetryMachine = id
			}
		}
	}
	sort.Strings(included)
	boot := fleetRandom(16)
	if _, err := db.ExecContext(ctx, `INSERT INTO machine_inventory
 (machine_id,boot_id,sequence,agent_version,hostname,os,arch,logical_cpus,cpu_model,
  memory_total_bytes,disk_total_bytes,sampled_at,received_at)
 VALUES(?,?,1,'edge-node/0.1','cdn-host','linux','amd64',4,'test cpu',1048576,2097152,
 UTC_TIMESTAMP(6),UTC_TIMESTAMP(6))`, telemetryMachine, boot); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO capacity_samples
 (id,machine_id,sampled_at,cpu_millis,ram_bytes,disk_bytes,open_fds)
 VALUES(?,?,UTC_TIMESTAMP(6),500,262144,524288,12)`, fleetRandom(16), telemetryMachine); err != nil {
		t.Fatal(err)
	}

	items, err := service.CDNMachines(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != len(included) {
		t.Fatalf("cdn machines = %+v", items)
	}
	for i, item := range items {
		if item.ID != included[i] {
			t.Fatalf("order[%d] = %s, want %s", i, item.ID, included[i])
		}
	}
	online := items[sort.SearchStrings(included, hex.EncodeToString(telemetryMachine))]
	if online.Inventory == nil || online.Inventory.Hostname != "cdn-host" || online.Capacity == nil || online.Capacity.OpenFDs != 12 {
		t.Fatalf("cdn machine telemetry = %+v", online)
	}

	first, err := service.CDNMachines(ctx, "", 1)
	if err != nil || len(first) != 2 || first[0].ID != included[0] || first[1].ID != included[1] {
		t.Fatalf("first CDN page = %+v, err=%v", first, err)
	}
	tail, err := service.CDNMachines(ctx, first[0].ID, 1)
	if err != nil || len(tail) != 1 || tail[0].ID != included[1] {
		t.Fatalf("tail CDN page = %+v, err=%v", tail, err)
	}
	for _, bad := range []struct {
		after string
		limit int
	}{{"", 0}, {"", 101}, {"bad", 10}} {
		if _, err := service.CDNMachines(ctx, bad.after, bad.limit); err != ErrInvalid {
			t.Errorf("invalid CDN page %+v: %v", bad, err)
		}
	}
}

func TestFirstForwardMachineInitializesAndRetainsListenerPorts(t *testing.T) {
	db, ctx := fleetTestDB(t), t.Context()
	svc := New(db)
	if err := svc.EnsureDefaultPool(ctx); err != nil {
		t.Fatal(err)
	}
	actor := id()
	if _, err := db.ExecContext(ctx, "INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff','operator@example.test',1)", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','machine',UNHEX(REPEAT('00',16)))", id(), actor); err != nil {
		t.Fatal(err)
	}
	create := Command{Action: Create, Name: "forward", FaultDomain: "dc", ForwardProxy: true}
	run := func(cmd Command) Result {
		t.Helper()
		out, err := svc.Execute(ctx, actor, id(), id(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	testPorts := func(machine string, http, socks int) {
		t.Helper()
		var gotMachine string
		var h, s int
		if err := db.QueryRowContext(ctx, "SELECT LOWER(HEX(machine_id)),http_port,socks_port FROM forward_control WHERE id=1").Scan(&gotMachine, &h, &s); err != nil || gotMachine != machine || h != http || s != socks {
			t.Fatalf("binding %s %d %d %v", gotMachine, h, s, err)
		}
	}
	first := run(create)
	testPorts(first.ID, 18080, 18081)
	create.Name = "second"
	create.HTTPPort, create.SOCKS5Port = 8081, 1080
	if _, err := svc.Execute(ctx, actor, id(), id(), create); err != ErrConflict {
		t.Fatalf("conflicting assignment: %v", err)
	}
	testPorts(first.ID, 18080, 18081)
	run(Command{Action: Revoke, MachineID: first.ID, Reason: "replacement"})
	second := run(create)
	testPorts(second.ID, 8081, 1080)
	run(Command{Action: Revoke, MachineID: second.ID, Reason: "replacement"})
	create.Name, create.HTTPPort, create.SOCKS5Port = "third", 0, 0
	testPorts(run(create).ID, 8081, 1080)
}

func TestUndrainOfflineReceiptAndReplay(t *testing.T) {
	db, ctx := fleetTestDB(t), t.Context()
	svc := New(db)
	if err := svc.EnsureDefaultPool(ctx); err != nil {
		t.Fatal(err)
	}
	actor := id()
	if _, err := db.ExecContext(ctx, "INSERT INTO identities(id,audience,email_key,auth_epoch) VALUES(UNHEX(?),'staff','operator@example.test',1)", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "INSERT INTO staff_roles(id,identity_id,audience,role_key,scope_id) VALUES(UNHEX(?),UNHEX(?),'staff','machine',UNHEX(REPEAT('00',16)))", id(), actor); err != nil {
		t.Fatal(err)
	}
	create := Command{Action: Create, Name: "forward", FaultDomain: "dc", ForwardProxy: true}
	run := func(cmd Command) Result {
		t.Helper()
		out, err := svc.Execute(ctx, actor, id(), id(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	machine := run(create).ID
	if _, err := db.Exec("UPDATE machines SET lifecycle='unknown' WHERE id=UNHEX(?)", machine); err != nil {
		t.Fatal(err)
	}
	run(Command{Action: Drain, MachineID: machine})
	key := id()
	for i := 0; i < 2; i++ {
		result, err := svc.Execute(ctx, actor, key, id(), Command{Action: Undrain, MachineID: machine})
		if err != nil || result.ID != machine || result.State != "unknown" {
			t.Fatalf("undrain: %+v %v", result, err)
		}
		if i == 0 {
			run(Command{Action: Drain, MachineID: machine})
		}
	}
}
