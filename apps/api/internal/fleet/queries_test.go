package fleet

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
	"time"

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
	schema, err := os.ReadFile("../../../../db/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(string(schema)); err != nil {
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
	got, err := service.Machine(ctx, machineHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Capabilities) != 2 || got.Capabilities[0] != "cdn_https_v1" || got.Inventory == nil ||
		got.Inventory.Hostname != "host-a" || got.Inventory.LogicalCPUs != 8 || got.Capacity == nil ||
		got.Capacity.CPUMillis != 1250 || got.Capacity.MemoryUsedBytes != 262144 || got.Capacity.OpenFDs != 37 {
		t.Fatalf("machine telemetry = %+v", got)
	}
	items, err := service.Machines(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Inventory == nil || items[0].Capacity == nil || items[0].ID != machineHex {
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
