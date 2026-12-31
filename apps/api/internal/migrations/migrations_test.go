package migrations

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

const schemaFile = "../../../../db/schema.sql"

func TestPinnedBaseline(t *testing.T) {
	script, err := baseline(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(script, "\nCREATE TABLE ") != baselineTables ||
		strings.Count(script, ";") != baselineTables+3 {
		t.Fatal("check the v1 SQL statement boundaries before publishing the migration")
	}
	other := filepath.Join(t.TempDir(), "schema.sql")
	if err := os.WriteFile(other, []byte(script+"SELECT 1;"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := baseline(other); err == nil {
		t.Fatal("accepted an unrecognized migration artifact")
	}
}

func database(t *testing.T) *sql.DB {
	t.Helper()
	socket := os.Getenv("EDGE_FLEET_TEST_SOCKET")
	if socket == "" {
		t.Skip("set EDGE_FLEET_TEST_SOCKET to an isolated MariaDB socket")
	}
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	cfg.Timeout = 3 * time.Second
	cfg.ParseTime = true
	open := func() *sql.DB {
		t.Helper()
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		db := sql.OpenDB(connector)
		t.Cleanup(func() { db.Close() })
		return db
	}
	admin := open()
	name := "edge_migrations_" + hex.EncodeToString(randBytes())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	cfg.DBName = name
	return open()
}

func randBytes() []byte {
	raw := make([]byte, 8)
	rand.Read(raw)
	return raw
}

func TestConcurrentInitializationAndDrift(t *testing.T) {
	ctx, db := t.Context(), database(t)
	if err := Check(ctx, db); err == nil {
		t.Fatal("accepted an empty database")
	}
	const clients = 4
	var starts atomic.Int32
	done := make(chan error, clients)
	for range clients {
		go func() {
			done <- ApplyWithInitializer(ctx, db, schemaFile, func(_ *sql.Conn) error {
				starts.Add(1)
				return nil
			})
		}()
	}
	for range clients {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if t.Failed() {
		return
	}
	if starts.Load() != 1 {
		t.Fatalf("new database initialized %d times", starts.Load())
	}

	exec := func(query string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	ready := func() {
		t.Helper()
		if err := Check(ctx, db); err != nil {
			t.Fatal(err)
		}
		if err := Apply(ctx, db, schemaFile); err != nil {
			t.Fatal(err)
		}
	}
	reject := func() {
		t.Helper()
		if err := Check(ctx, db); err == nil {
			t.Fatal("replica accepted incompatible schema")
		}
		if err := Apply(ctx, db, schemaFile); err == nil {
			t.Fatal("reapplied baseline over incompatible schema")
		}
	}

	exec("INSERT INTO organizations(id,name) VALUES('test','preserved')")
	ready()
	exec(fmt.Sprintf("UPDATE edge_schema_migrations SET version=%d WHERE version=%d", latestVersion+1, latestVersion))
	reject()
	exec(fmt.Sprintf("UPDATE edge_schema_migrations SET version=%d WHERE version=%d", latestVersion, latestVersion+1))
	exec("UPDATE edge_schema_migrations SET source_sha256=REPEAT('0',64) WHERE version=7")
	reject()
	exec("UPDATE edge_schema_migrations SET source_sha256='" + migration7SHA256 + "' WHERE version=7")
	ready()
	exec("ALTER TABLE organizations MODIFY name VARCHAR(127) NOT NULL")
	reject()
	exec("ALTER TABLE organizations MODIFY name VARCHAR(128) NOT NULL")
	exec("ALTER TABLE organizations ADD INDEX changed(name)")
	reject()
	exec("ALTER TABLE organizations DROP INDEX changed")
	exec("ALTER TABLE organizations ADD CONSTRAINT changed CHECK(name<>'')")
	reject()
	exec("ALTER TABLE organizations DROP CONSTRAINT changed")
	ready()
	exec("UPDATE edge_schema_migrations SET applied_at=NULL,structure_sha256=NULL WHERE version=7")
	reject()
	var stored string
	if err := db.QueryRowContext(ctx, "SELECT name FROM organizations").Scan(&stored); err != nil || stored != "preserved" {
		t.Fatalf("existing data changed after migration attempts: %v", err)
	}
}

func TestLockCancellationAndUnmanagedDatabase(t *testing.T) {
	ctx, db := t.Context(), database(t)
	blocker, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	var acquired int
	if err := blocker.QueryRowContext(ctx, acquireLock).Scan(&acquired); err != nil || acquired != 1 {
		t.Fatalf("lock migration target: %v", err)
	}
	short, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if err := Apply(short, db, schemaFile); err == nil || short.Err() == nil {
		t.Fatal("migration did not wait on the connection holding the lock")
	}
	if _, err := blocker.ExecContext(ctx, "SELECT RELEASE_ALL_LOCKS()"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "CREATE TABLE unrelated (id INT)"); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db, schemaFile); err == nil {
		t.Fatal("adopted an unmanaged database")
	}
	var tables string
	if err := db.QueryRowContext(ctx, `SELECT GROUP_CONCAT(TABLE_NAME)
 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()`).Scan(&tables); err != nil || tables != "unrelated" {
		t.Fatalf("unexpected writes to unmanaged database: %v", err)
	}
}

func TestRestoredSchemaAndLedger(t *testing.T) {
	ctx, original, restored := t.Context(), database(t), database(t)
	if err := Apply(ctx, original, schemaFile); err != nil {
		t.Fatal(err)
	}
	// Replay the engine's DDL, including auto-generated index and constraint
	// names, in a new database as a logical database restore would do.
	rows, err := original.QueryContext(ctx, "SHOW TABLES")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	restore, err := restored.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer restore.Close()
	if _, err := restore.ExecContext(ctx, "SET foreign_key_checks=0"); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		var table, ddl string
		if err := original.QueryRowContext(ctx, "SHOW CREATE TABLE "+name).Scan(&table, &ddl); err != nil {
			t.Fatal(err)
		}
		if _, err := restore.ExecContext(ctx, ddl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := restore.ExecContext(ctx, "SET foreign_key_checks=1"); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, restored); err == nil {
		t.Fatal("accepted schema without a migration record")
	}
	var source string
	if err := original.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&source); err != nil {
		t.Fatal(err)
	}
	if _, err := restore.ExecContext(ctx, "INSERT INTO edge_schema_migrations SELECT * FROM "+source+".edge_schema_migrations"); err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, restored); err != nil {
		t.Fatal(err)
	}
}

func TestRejectUncommittedOrUnconstrainedSession(t *testing.T) {
	ctx, db := t.Context(), database(t)
	db.SetMaxOpenConns(1)
	for _, setting := range []string{"autocommit", "foreign_key_checks", "unique_checks", "check_constraint_checks"} {
		if _, err := db.ExecContext(ctx, "SET "+setting+"=0"); err != nil {
			t.Fatal(err)
		}
		if err := Apply(ctx, db, schemaFile); err == nil {
			t.Fatalf("attempted migration with disabled %s", setting)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE()`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("migration modified the database despite invalid session settings: %v", err)
	}
}

func TestUpgradeRejectsDriftAndUnknownLedgerEntriesBeforeDDL(t *testing.T) {
	ctx, db := t.Context(), database(t)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	script, err := baseline(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, createLedger); err != nil {
		t.Fatal(err)
	}
	if err = applyOne(ctx, conn, baselineVersion, baselineSHA256, script); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("ALTER TABLE organizations ADD COLUMN unexpected INT"); err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db, schemaFile); err == nil {
		t.Fatal("accepted drifted v1")
	}
	var count int
	if err = db.QueryRow("SELECT COUNT(*) FROM edge_schema_migrations").Scan(&count); err != nil || count != 1 {
		t.Fatalf("ledger changed: %d %v", count, err)
	}
	if _, err = db.Exec("ALTER TABLE organizations DROP COLUMN unexpected"); err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db, schemaFile); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO edge_schema_migrations SELECT version+1,source_sha256,structure_sha256,started_at,applied_at FROM edge_schema_migrations WHERE version=?`, latestVersion); err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db, schemaFile); err == nil {
		t.Fatal("accepted newer version")
	}
}

func TestSingBoxProfileUpgrade(t *testing.T) {
	ctx, db := t.Context(), database(t)
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	script, err := baseline(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	exec(createLedger)
	if err := applyOne(ctx, conn, baselineVersion, baselineSHA256, script); err != nil {
		t.Fatal(err)
	}
	for _, m := range pendingMigrations() {
		if m.version >= 30 {
			break
		}
		if err := applyOne(ctx, conn, m.version, m.sha256, m.script); err != nil {
			t.Fatal(err)
		}
	}
	// The original and corrected v29 differ only in the usage backfill.
	exec("UPDATE edge_schema_migrations SET source_sha256=? WHERE version=29", migration29OriginalSHA256)
	exec(`INSERT INTO proxy_realms(id,name,allowed_protocols,revision) VALUES
 (UNHEX('a7f2e0b1c3d44e5f8a9b0c1d2e3f4a5b'),'edge-subscription-singbox','["vless"]',7),
 ('private','private','["vless"]',1)`)
	const insert = `INSERT INTO proxy_services(id,org_id,name,protocol,template_ref,min_ready,link_transport,security_mode,flow_key)
 VALUES(?,'ops',?,?,'ref',1,?,?,?)`
	exec(insert, "old", "old", "vless", "tcp", "reality", "xtls-rprx-vision")
	if err := Apply(ctx, db, schemaFile); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db, schemaFile); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM proxy_realms WHERE
 (name='edge-subscription-singbox' AND revision=8 AND JSON_LENGTH(allowed_protocols)=2
 AND JSON_CONTAINS(allowed_protocols,'"shadowtls"') AND JSON_CONTAINS(allowed_protocols,'"vless"'))
 OR (name='private' AND revision=1 AND JSON_LENGTH(allowed_protocols)=1)`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("unexpected realm changes: %d, %v", count, err)
	}
	for i, p := range [][3]string{{"naive", "quic", "tls"}, {"shadowtls", "tcp", "native"}, {"trojan", "grpc", "reality"}, {"vless", "http", "reality"}} {
		name := fmt.Sprintf("new-%d", i)
		exec(insert, name, name, p[0], p[1], p[2], "")
	}
	for _, p := range [][4]string{{"shadowtls", "udp", "native", ""}, {"naive", "tcp", "none", ""}, {"vmess", "tcp", "reality", ""}, {"vless", "grpc", "reality", "xtls-rprx-vision"}} {
		if _, err := db.Exec(insert, "bad", "bad", p[0], p[1], p[2], p[3]); err == nil {
			t.Fatalf("accepted invalid combination %v", p)
		}
	}
	exec("UPDATE edge_schema_migrations SET source_sha256=REPEAT('0',64) WHERE version=29")
	if err := Check(ctx, db); err == nil {
		t.Fatal("accepted an unknown migration 29 checksum")
	}
}
