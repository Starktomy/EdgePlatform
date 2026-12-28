// Package migrations installs the empty EdgePlatform schema and verifies its
// version and MariaDB metadata before a replica starts accepting traffic.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pin the exact v1 artifact shipped with this binary. Future upgrades need their
// own numbered migration and must preserve existing ledger entries.
const (
	version        = 1
	baselineSHA256 = "c7c90e805c7b6c811a9309f3b87c054e5494faf054e2ee9df5ec53de8c1fc17a"
	baselineTables = 170
)

// The lock is scoped to the selected database on a single writable primary.
const acquireLock = `SELECT GET_LOCK(CONCAT('edge:schema:', LEFT(SHA2(DATABASE(),256),48)),30)`

const createLedger = `CREATE TABLE edge_schema_migrations (
  version INT UNSIGNED PRIMARY KEY,
  source_sha256 CHAR(64) NOT NULL,
  structure_sha256 CHAR(64),
  started_at DATETIME(6) NOT NULL,
  applied_at DATETIME(6),
  CHECK ((structure_sha256 IS NULL) = (applied_at IS NULL))
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin`

func baseline(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != baselineSHA256 {
		return "", errors.New("schema.sql checksum does not match this EdgeAPI release")
	}
	return string(data), nil
}

// The completion marker must commit before releasing the migration lock. Both
// the migration and application rely on constraints being enforced by MariaDB.
func checkSession(ctx context.Context, conn *sql.Conn) error {
	var ready bool
	if err := conn.QueryRowContext(ctx, `SELECT DATABASE() IS NOT NULL AND @@autocommit
 AND @@foreign_key_checks AND @@unique_checks AND @@check_constraint_checks`).Scan(&ready); err != nil {
		return fmt.Errorf("read MariaDB session settings: %w", err)
	}
	if !ready {
		return errors.New("select an application database and enable autocommit and all constraint checks")
	}
	return nil
}

// Apply runs only as an explicit administrative command on an empty database.
// MariaDB DDL implicitly commits. Leave a dirty entry on any failure so retries
// cannot silently adopt a partial installation or destroy existing data.
func Apply(ctx context.Context, db *sql.DB, schemaPath string) error {
	script, err := baseline(schemaPath)
	if err != nil {
		return err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	// GET_LOCK and SET in the pinned script are session-scoped. Discard this
	// physical connection on every exit, even on cancellation, to release the
	// lock and keep migration-specific settings out of the service pool.
	defer func() {
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
	}()
	if err := checkSession(ctx, conn); err != nil {
		return err
	}
	var acquired sql.NullInt64
	if err := conn.QueryRowContext(ctx, acquireLock).Scan(&acquired); err != nil {
		return fmt.Errorf("acquire schema migration lock: %w", err)
	}
	if !acquired.Valid || acquired.Int64 != 1 {
		return errors.New("could not lock the selected database for migration")
	}
	var occupied, managed bool
	if err := conn.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE())
 OR EXISTS(SELECT 1 FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE())
 OR EXISTS(SELECT 1 FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE()),
 EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
 AND TABLE_NAME='edge_schema_migrations' AND TABLE_TYPE='BASE TABLE')`).Scan(&occupied, &managed); err != nil {
		return fmt.Errorf("inspect migration target: %w", err)
	}
	if managed {
		return check(ctx, conn)
	}
	if occupied {
		return errors.New("refusing to initialize a nonempty database without an EdgeAPI migration ledger")
	}

	if _, err := conn.ExecContext(ctx, createLedger); err != nil {
		return fmt.Errorf("create schema migration ledger: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO edge_schema_migrations(version,source_sha256,started_at)
 VALUES(?,?,UTC_TIMESTAMP(6))`, version, baselineSHA256); err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	// The pinned v1 file contains only SET and CREATE TABLE statements,
	// with no embedded semicolons. Keep driver multiStatements disabled.
	for i, statement := range strings.Split(script, ";") {
		if statement = strings.TrimSpace(statement); statement == "" {
			continue
		}
		if _, err := conn.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("incomplete schema migration v%d at statement %d: %w", version, i+1, err)
		}
	}
	digest, err := fingerprint(ctx, conn)
	if err != nil {
		return err
	}
	result, err := conn.ExecContext(ctx, `UPDATE edge_schema_migrations
 SET structure_sha256=?,applied_at=UTC_TIMESTAMP(6)
 WHERE version=? AND source_sha256=? AND applied_at IS NULL`, digest, version, baselineSHA256)
	if err != nil {
		return fmt.Errorf("finish schema migration: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("schema migration ledger changed during initialization")
	}
	return nil
}

// Check is read-only. Run it once per replica startup, not on every request.
func Check(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := checkSession(ctx, conn); err != nil {
		return err
	}
	return check(ctx, conn)
}

func check(ctx context.Context, conn *sql.Conn) error {
	var count, current int
	var source string
	var applied bool
	var expected sql.NullString
	err := conn.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM edge_schema_migrations),
 version,source_sha256,structure_sha256,applied_at IS NOT NULL
 FROM edge_schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&count, &current, &source, &expected, &applied)
	if err != nil {
		return fmt.Errorf("read schema migration ledger (initialize an empty database with migrate): %w", err)
	}
	if count != 1 || current != version || source != baselineSHA256 {
		return errors.New("schema version or migration checksum does not match this EdgeAPI release")
	}
	if !applied || !expected.Valid {
		return errors.New("incomplete schema migration, inspect the database and restore from a verified backup")
	}
	actual, err := fingerprint(ctx, conn)
	if err != nil {
		return err
	}
	if actual != expected.String {
		return errors.New("database structure has drifted from the applied schema")
	}
	return nil
}

// Compare structural metadata without reading any application rows. Exclude
// database names, current grants, row counts, index cardinalities and counters
// so writes and restores under another database name do not change the digest.
var metadata = [...]string{
	`SELECT JSON_ARRAY(TABLE_NAME,TABLE_TYPE,ENGINE,TABLE_COLLATION) FROM information_schema.TABLES
 WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME`,
	`SELECT JSON_ARRAY(TABLE_NAME,COLUMN_NAME,ORDINAL_POSITION,COLUMN_DEFAULT,IS_NULLABLE,
 COLUMN_TYPE,COLLATION_NAME,EXTRA,GENERATION_EXPRESSION) FROM information_schema.COLUMNS
 WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,ORDINAL_POSITION`,
	`SELECT JSON_ARRAY(TABLE_NAME,INDEX_NAME,NON_UNIQUE,SEQ_IN_INDEX,COLUMN_NAME,COLLATION,
 SUB_PART,INDEX_TYPE,IGNORED) FROM information_schema.STATISTICS
 WHERE TABLE_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY INDEX_NAME,SEQ_IN_INDEX`,
	`SELECT JSON_ARRAY(TABLE_NAME,CONSTRAINT_NAME,COLUMN_NAME,ORDINAL_POSITION,
 REFERENCED_TABLE_SCHEMA=TABLE_SCHEMA,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME)
 FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=DATABASE()
 ORDER BY BINARY TABLE_NAME,BINARY CONSTRAINT_NAME,ORDINAL_POSITION`,
	`SELECT JSON_ARRAY(TABLE_NAME,CONSTRAINT_NAME,UPDATE_RULE,DELETE_RULE) FROM information_schema.REFERENTIAL_CONSTRAINTS
 WHERE CONSTRAINT_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY CONSTRAINT_NAME`,
	`SELECT JSON_ARRAY(TABLE_NAME,CONSTRAINT_NAME,CHECK_CLAUSE) FROM information_schema.CHECK_CONSTRAINTS
 WHERE CONSTRAINT_SCHEMA=DATABASE() ORDER BY BINARY TABLE_NAME,BINARY CONSTRAINT_NAME`,
}

func fingerprint(ctx context.Context, conn *sql.Conn) (string, error) {
	h := sha256.New()
	for group, query := range metadata {
		rows, err := conn.QueryContext(ctx, query)
		if err != nil {
			return "", fmt.Errorf("inspect schema metadata: %w", err)
		}
		var count int
		for rows.Next() {
			var row []byte
			if err := rows.Scan(&row); err != nil {
				rows.Close()
				return "", err
			}
			h.Write([]byte{byte(group)})
			h.Write(row)
			count++
		}
		if err := rows.Err(); err != nil {
			return "", err
		}
		if group == 0 && count != baselineTables+1 {
			return "", fmt.Errorf("expected %d tables including the migration ledger, found %d", baselineTables+1, count)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
