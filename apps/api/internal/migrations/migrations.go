// Package migrations installs the empty EdgePlatform schema and verifies its
// version and MariaDB metadata before a replica starts accepting traffic.
package migrations

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pin the exact v1 artifact shipped with this binary. Every later upgrade has
// its own numbered, embedded migration and preserves the complete ledger.
const (
	baselineVersion   = 1
	latestVersion     = 37
	baselineSHA256    = "c7c90e805c7b6c811a9309f3b87c054e5494faf054e2ee9df5ec53de8c1fc17a"
	baselineTables    = 170
	migration2SHA256  = "4ca3fa3a3ff48115050459be7e6933fe324af7dac8eb5121514b1a7ce1de236d"
	migration3SHA256  = "259c70577d8c6014883282b2ba2de5d27f6e8e86704dd8ce67fd4ab15bbdef7c"
	migration4SHA256  = "7d1fce7b741296ef4c4e1931e962a2fe9389feba5dd797b8eab93b267d476144"
	migration5SHA256  = "79ef79334be00703f3e1d36fe23e91ee4765d891b1cce755b6371c0335659ca4"
	migration6SHA256  = "14c01a4eaf184c04d35df9fb1b1d30249737f964396b58bda137e9ae835f060c"
	migration7SHA256  = "7d376d45a05a255edcfdb033f8e99f2a1f5d2264c59a6848858cc4edfd7a025a"
	migration8SHA256  = "b989bc511167f1bdcc8468795366350864f429572d6c554dca8c19ae5b73743f"
	migration9SHA256  = "ba89fe134066eb3cac0479578c9ec8f27b1cb1fc17abb91aa83bcfd0696aa06e"
	migration10SHA256 = "21ce48100eb9d04fa6a97fb757fe15de6c8039c3d4f84758ed57f4a6c730e9d5"
	migration11SHA256 = "f958fddf59f144e1fa23323aa7678a94b7bb58ca9c56f2d8122ff1e1960a765d"
	migration12SHA256 = "93407c331c097cd5528b5a8633db70f73aeb17cd351b4a21c9e49845c3fdfdf6"
	migration13SHA256 = "9f3d806fb3bc935043748d04c18623b978af82a96ee51f0c9dcca5de12c8bad1"
	migration14SHA256 = "3f47e40e5866674d434b9cc461e8b54dec8f8c47740fc0e3df34af85972a50ce"
	migration15SHA256 = "e85a3596c273ccfcb9cf884fdf9db6e00e6bdbea724652cda3693ec3f5b32f7f"
	migration16SHA256 = "c51079f45adda73da6067229b65c580247dfc239b04e1423855341db845e7af6"
	migration17SHA256 = "22a3a9de6f14c433f3981729d3dca06feed3cd5cde513dc4eb6611c7c9465062"
	migration18SHA256 = "17d52599f19de1fad1c016ff000135c05f70482b0b28184145a46685a9b1f713"
	migration19SHA256 = "6f192a19ac2f1182849f5ec87b39aa27b47bce07606039737a10dd00fc38657d"
	migration20SHA256 = "97b7d8faa1534be9937fc4f59c049b204ae20587f6b293e2adccdfe527585ace"
	migration21SHA256 = "1d6bfb8249b6eb58a67c30059dcc51a8586b2c0f20505531b20f144bd9175afb"
	migration22SHA256 = "a3131cca4a437dc7bf1a761d2ae08694fdcbdf0c3f1fa3edf1a1cf601872813f"
	migration23SHA256 = "56e02af651e71d075f4268385755006be73437579380c93e140e43afb38d6dab"
	migration24SHA256 = "98e468d95569ebfd391671c3657cb6306feaa08ef1336defd73247cf7569d81a"
	migration25SHA256 = "ba0c58297d663b3615e4fea6fae593036926a80513f8f4b89c0d7d43d0a06786"
	migration26SHA256 = "7ddc340edf1e0ede5690b8d917d7b964c93a8dc52b1d581590236c1884ed28af"
	migration27SHA256 = "dbcdeb10bd2415f2237afd3e822965623af8f1a44f3dbad797fbcef0cd40ac4e"
	migration28SHA256 = "3ba5a739a7b3805908df0648b071233bb6122225867ba220bb337c097de3ef94"
	migration29SHA256 = "0a6b17e00ac5164391d0fa3359255bdefaa07dcfe9bd539668ea4504a6e78282"
	migration30SHA256 = "7c27a32b2e0bca19e1be8b6a677cdc623c11ae65d95d2bfce0ce94b7fcc835c7"
	migration31SHA256 = "ce1415f28454e14b94a9372540953992d87f5dcf1722e1a8f9d26169290fb9ae"
	migration32SHA256 = "64ae8c3e319f37eb19d1b79280090de6ddf4dff1b2105cba46726670875c2ca1"
	migration33SHA256 = "7d97db03723b4ab7535a4d7cdf5de774d06b8ad3c3ccf7780713a5a722bd9e89"
	migration34SHA256 = "2378007b7cd92f56a3c5175b390db0ea2a75aa0c8e816a0aa7fc9ea1736ac492"
	migration35SHA256 = "9b4fc9d3c70b79120bea0fed74513d67fcdfb3fcd8d29ca6c7ecc67eb60665f5"
	migration36SHA256 = "c007d49e9cb4e4b499c90ac53bdc1fadfa9afa82dd56d1634fad272b710edc66"
	migration37SHA256 = "320285000c493f01da289f7e42bbf3f4206961f021716795e1753ee30a98c560"
)

const migration29OriginalSHA256 = "0bd2a4739ff44a7fb5421c1c618ead1fee8a7f7897f428141ce2aafa81a91a73"

//go:embed sql/002_operational_controls.sql
var migration2 []byte

//go:embed sql/003_routing_fib_observations.sql
var migration3 []byte

//go:embed sql/004_key_rotation_observations.sql
var migration4 []byte

//go:embed sql/005_proxy_device_limits.sql
var migration5 []byte

//go:embed sql/006_cdn_access_logs.sql
var migration6 []byte

//go:embed sql/007_cdn_dns_steering.sql
var migration7 []byte

//go:embed sql/008_payment_recovery.sql
var migration8 []byte

//go:embed sql/009_proxy_lease_bindings.sql
var migration9 []byte

//go:embed sql/010_cdn_geo_rules.sql
var migration10 []byte

//go:embed sql/011_proxy_grant_returns.sql
var migration11 []byte

//go:embed sql/012_customer_security_mail.sql
var migration12 []byte

//go:embed sql/013_customer_operations.sql
var migration13 []byte

//go:embed sql/014_support_publications.sql
var migration14 []byte

//go:embed sql/015_customer_email_factor.sql
var migration15 []byte

//go:embed sql/016_catalog_revision.sql
var migration16 []byte

//go:embed sql/017_proxy_egress.sql
var migration17 []byte

//go:embed sql/018_proxy_contract_terms.sql
var migration18 []byte

//go:embed sql/019_auth_request_budgets.sql
var migration19 []byte

//go:embed sql/020_cdn_waf_events.sql
var migration20 []byte

//go:embed sql/021_security.sql
var migration21 []byte

//go:embed sql/022_crs_evidence.sql
var migration22 []byte

//go:embed sql/023_renewal_dispatch.sql
var migration23 []byte

//go:embed sql/024_cdn_cache_metrics.sql
var migration24 []byte

//go:embed sql/025_cdn_http3_origins.sql
var migration25 []byte

//go:embed sql/026_platform_settings.sql
var migration26 []byte

//go:embed sql/027_discovery_tokens.sql
var migration27 []byte

//go:embed sql/028_cdn_operations.sql
var migration28 []byte

//go:embed sql/029_usage_and_release_bindings.sql
var migration29 []byte

//go:embed sql/030_singbox_features.sql
var migration30 []byte

//go:embed sql/031_forward_binding_index.sql
var migration31 []byte

//go:embed sql/032_operator_revisions.sql
var migration32 []byte

//go:embed sql/033_machine_resources.sql
var migration33 []byte

//go:embed sql/034_cdn_clusters.sql
var migration34 []byte

//go:embed sql/035_proxy_nodes.sql
var migration35 []byte

//go:embed sql/036_host_network.sql
var migration36 []byte

//go:embed sql/037_proxy_handoff.sql
var migration37 []byte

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

// Every later upgrade has a stable source digest so a binary cannot silently
// apply a different SQL file under an existing version number.
type migration struct {
	version uint
	sha256  string
	script  string
}

func pendingMigrations() []migration {
	return []migration{
		{version: 2, sha256: migration2SHA256, script: string(migration2)},
		{version: 3, sha256: migration3SHA256, script: string(migration3)},
		{version: 4, sha256: migration4SHA256, script: string(migration4)},
		{version: 5, sha256: migration5SHA256, script: string(migration5)},
		{version: 6, sha256: migration6SHA256, script: string(migration6)},
		{version: 7, sha256: migration7SHA256, script: string(migration7)},
		{version: 8, sha256: migration8SHA256, script: string(migration8)},
		{version: 9, sha256: migration9SHA256, script: string(migration9)},
		{version: 10, sha256: migration10SHA256, script: string(migration10)},
		{version: 11, sha256: migration11SHA256, script: string(migration11)},
		{version: 12, sha256: migration12SHA256, script: string(migration12)},
		{version: 13, sha256: migration13SHA256, script: string(migration13)},
		{version: 14, sha256: migration14SHA256, script: string(migration14)},
		{version: 15, sha256: migration15SHA256, script: string(migration15)},
		{version: 16, sha256: migration16SHA256, script: string(migration16)},
		{version: 17, sha256: migration17SHA256, script: string(migration17)},
		{version: 18, sha256: migration18SHA256, script: string(migration18)},
		{version: 19, sha256: migration19SHA256, script: string(migration19)},
		{version: 20, sha256: migration20SHA256, script: string(migration20)},
		{version: 21, sha256: migration21SHA256, script: string(migration21)},
		{version: 22, sha256: migration22SHA256, script: string(migration22)},
		{version: 23, sha256: migration23SHA256, script: string(migration23)},
		{version: 24, sha256: migration24SHA256, script: string(migration24)},
		{version: 25, sha256: migration25SHA256, script: string(migration25)},
		{version: 26, sha256: migration26SHA256, script: string(migration26)},
		{version: 27, sha256: migration27SHA256, script: string(migration27)},
		{version: 28, sha256: migration28SHA256, script: string(migration28)},
		{version: 29, sha256: migration29SHA256, script: string(migration29)},
		{version: 30, sha256: migration30SHA256, script: string(migration30)},
		{version: 31, sha256: migration31SHA256, script: string(migration31)},
		{version: 32, sha256: migration32SHA256, script: string(migration32)},
		{version: 33, sha256: migration33SHA256, script: string(migration33)},
		{version: 34, sha256: migration34SHA256, script: string(migration34)},
		{version: 35, sha256: migration35SHA256, script: string(migration35)},
		{version: 36, sha256: migration36SHA256, script: string(migration36)},
		{version: 37, sha256: migration37SHA256, script: string(migration37)},
	}
}

// Apply initializes an empty database or advances a managed database through
// every embedded migration. MariaDB DDL implicitly commits. A failed entry is
// left incomplete so operators must inspect and repair it before retrying.
func Apply(ctx context.Context, db *sql.DB, schemaPath string) error {
	return ApplyWithInitializer(ctx, db, schemaPath, nil)
}

// ApplyWithInitializer lets the installing replica seed a newly created
// database under the same writer lock. Never run the initializer on upgrade,
// restore, repeated migration or a competing replica.
func ApplyWithInitializer(ctx context.Context, db *sql.DB, schemaPath string, initialize func(*sql.Conn) error) error {
	script, err := baseline(schemaPath)
	if err != nil {
		return err
	}
	return withSchemaLock(ctx, db, func(conn *sql.Conn) error {
		return apply(ctx, conn, script, initialize)
	})
}

// WithBackup checks the source and holds the migration lock for the entire
// logical dump and its manifest write. Application DML can continue.
func WithBackup(ctx context.Context, db *sql.DB, dump func(*sql.Conn) error) error {
	return withSchemaLock(ctx, db, func(conn *sql.Conn) error {
		if err := check(ctx, conn); err != nil {
			return err
		}
		return dump(conn)
	})
}

// WithRestore serializes the empty-target check, import and final structure
// verification with other restorations and migrations on this writer.
func WithRestore(ctx context.Context, db *sql.DB, restore func() error) error {
	return withSchemaLock(ctx, db, func(conn *sql.Conn) error {
		occupied, _, err := inspectTarget(ctx, conn)
		if err != nil {
			return err
		}
		if occupied {
			return errors.New("restore target is not empty")
		}
		if err := restore(); err != nil {
			return err
		}
		return check(ctx, conn)
	})
}

func withSchemaLock(ctx context.Context, db *sql.DB, operation func(*sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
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
	return operation(conn)
}

func inspectTarget(ctx context.Context, conn *sql.Conn) (bool, bool, error) {
	var occupied, managed bool
	if err := conn.QueryRowContext(ctx, `SELECT
 EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE())
 OR EXISTS(SELECT 1 FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE())
 OR EXISTS(SELECT 1 FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE()),
 EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
 AND TABLE_NAME='edge_schema_migrations' AND TABLE_TYPE='BASE TABLE')`).Scan(&occupied, &managed); err != nil {
		return false, false, fmt.Errorf("inspect database target: %w", err)
	}
	return occupied, managed, nil
}

func apply(ctx context.Context, conn *sql.Conn, script string, initialize func(*sql.Conn) error) error {
	occupied, managed, err := inspectTarget(ctx, conn)
	if err != nil {
		return err
	}
	if !managed {
		if occupied {
			return errors.New("refusing to initialize a nonempty database without an EdgeAPI migration ledger")
		}
		if _, err := conn.ExecContext(ctx, createLedger); err != nil {
			return fmt.Errorf("create schema migration ledger: %w", err)
		}
		if err := applyOne(ctx, conn, baselineVersion, baselineSHA256, script); err != nil {
			return err
		}
	}
	if err := validateLedger(ctx, conn, false); err != nil {
		return err
	}
	var current uint
	if err := conn.QueryRowContext(ctx, `SELECT version FROM edge_schema_migrations ORDER BY version DESC LIMIT 1`).Scan(&current); err != nil {
		return err
	}
	// Validate the previous fingerprint before capturing a new one. Otherwise
	// an unrelated schema edit becomes part of the newly trusted structure.
	if managed && current < latestVersion {
		if err := verifyStructure(ctx, conn, current); err != nil {
			return err
		}
	}
	for _, next := range pendingMigrations() {
		if current >= next.version {
			continue
		}
		if next.version != current+1 {
			return fmt.Errorf("missing migration %d before %d", current+1, next.version)
		}
		if err := applyOne(ctx, conn, next.version, next.sha256, next.script); err != nil {
			return err
		}
		current = next.version
	}
	if err := check(ctx, conn); err != nil {
		return err
	}
	if !managed && initialize != nil {
		return initialize(conn)
	}
	return nil
}

func applyOne(ctx context.Context, conn *sql.Conn, version uint, source, script string) error {
	if _, err := conn.ExecContext(ctx, `INSERT INTO edge_schema_migrations(version,source_sha256,started_at)
 VALUES(?,?,UTC_TIMESTAMP(6))`, version, source); err != nil {
		return fmt.Errorf("begin schema migration v%d: %w", version, err)
	}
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
 WHERE version=? AND source_sha256=? AND applied_at IS NULL`, digest, version, source)
	if err != nil {
		return fmt.Errorf("finish schema migration v%d: %w", version, err)
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("schema migration v%d ledger changed during initialization", version)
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
	if err := validateLedger(ctx, conn, true); err != nil {
		return err
	}
	return verifyStructure(ctx, conn, latestVersion)
}

func verifyStructure(ctx context.Context, conn *sql.Conn, version uint) error {
	var expected string
	if err := conn.QueryRowContext(ctx, `SELECT structure_sha256 FROM edge_schema_migrations
 WHERE version=? AND applied_at IS NOT NULL`, version).Scan(&expected); err != nil {
		return errors.New("incomplete migration, inspect the database and restore from a verified backup")
	}
	actual, err := fingerprint(ctx, conn)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("database structure has drifted from the applied schema")
	}
	return nil
}

func validateLedger(ctx context.Context, conn *sql.Conn, requireLatest bool) error {
	sources := map[uint]string{baselineVersion: baselineSHA256}
	for _, m := range pendingMigrations() {
		if m.version != uint(len(sources))+1 || fmt.Sprintf("%x", sha256.Sum256([]byte(m.script))) != m.sha256 {
			return fmt.Errorf("invalid embedded migration %d", m.version)
		}
		sources[m.version] = m.sha256
	}
	if len(sources) != latestVersion {
		return errors.New("incomplete embedded migration chain")
	}
	rows, err := conn.QueryContext(ctx, `SELECT version,source_sha256,structure_sha256,applied_at
 FROM edge_schema_migrations ORDER BY version`)
	if err != nil {
		return fmt.Errorf("read schema migration ledger (initialize an empty database with migrate): %w", err)
	}
	defer rows.Close()
	var expected uint = baselineVersion
	var count int
	for rows.Next() {
		var version uint
		var source string
		var structure sql.NullString
		var applied sql.NullTime
		if err := rows.Scan(&version, &source, &structure, &applied); err != nil {
			return err
		}
		// The original v29 grouped by unit_key during backfill. Its DDL
		// and the resulting structure fingerprint are unchanged.
		original29 := version == 29 && source == migration29OriginalSHA256
		if version != expected || version > latestVersion || !applied.Valid || !structure.Valid || (sources[version] != source && !original29) {
			return errors.New("schema version or migration checksum does not match this EdgeAPI release")
		}
		expected++
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count == 0 || requireLatest && expected-1 != latestVersion {
		return errors.New("database requires pending migrations before serving")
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
		for rows.Next() {
			var row []byte
			if err := rows.Scan(&row); err != nil {
				rows.Close()
				return "", err
			}
			h.Write([]byte{byte(group)})
			h.Write(row)
		}
		if err := rows.Err(); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
