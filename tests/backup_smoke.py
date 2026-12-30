"""Exercise the production backup and empty-target restore commands."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from replica_smoke import ROOT, database, write


def run(api, args, env):
    return subprocess.run([api, *args], env=env, capture_output=True, text=True, timeout=60)


def command(api, args, env, *, reject=None):
    result = run(api, args, env)
    if reject is not None:
        assert result.returncode != 0 and reject in result.stderr, (result.returncode, result.stderr)
    elif result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return result


def exercise():
    api = Path(os.environ["EDGE_API_BIN"]).resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDGE_")}
    with ExitStack() as stack:
        work = Path(stack.enter_context(TemporaryDirectory(prefix="edge-backup-"))).resolve()
        admin, app, query = database(stack, work)
        migration = write(work / "migration.json", {"database": admin})
        command(api, ["migrate", "--config", migration, "--schema", ROOT / "db/schema.sql"], env)
        scripts = [ROOT / "db/schema.sql", *sorted((ROOT / "apps/api/internal/migrations/sql").glob("*.sql"))]
        expected = "\n".join(f"{version}\t{hashlib.sha256(script.read_bytes()).hexdigest()}"
                             for version, script in enumerate(scripts, 1))
        ledger = ("SELECT version,source_sha256 FROM edge_schema_migrations "
                  "WHERE applied_at IS NOT NULL ORDER BY version")
        assert query(ledger) == expected

        # The client must ignore ambient options and quote literal punctuation.
        env.update(HOME=str(work), TMPDIR=str(work))
        write(work / ".my.cnf", "[client]\nunknown-edge-client-option=true\n")
        password = Path(app["password_file"]).read_text() + ' #";\\n end '
        sql_password = password.replace("\\", "\\\\")
        query(f"ALTER USER '{app['user']}'@'localhost' IDENTIFIED BY '{sql_password}'")
        write(Path(app["password_file"]), password)
        secret = work / "dump.sql"
        backup = ["backup", "--config", write(work / "app.json", {"database": app}), "--output", secret]
        command(api, [*backup, "--expires", "100ms"], env, reject="expiry")
        command(api, [*backup, "--timeout", "0"], env, reject="timeout")
        command(api, backup, dict(env, MARIADB_DUMP_BIN="/bin/true"), reject="dump is empty")
        command(api, backup, dict(env, MARIADB_DUMP_BIN="/bin/false"), reject="dump failed")
        assert not secret.exists()
        assert query("SELECT COUNT(*) FROM backup_manifests") == "0"
        result = command(api, [*backup, "--expires", "24h"], env)
        raw = secret.read_bytes()
        checksum = hashlib.sha256(raw).hexdigest()
        assert len(raw) > 1000 and "sha256=" + checksum in result.stdout
        assert secret.stat().st_mode & 0o777 == 0o600
        for clause in [b"DROP TABLE", b"LOCK TABLES", b"DISABLE KEYS"]:
            assert clause not in raw
        assert query("SELECT LOWER(HEX(sha256)) FROM backup_manifests WHERE state='verified'") == checksum
        command(api, backup, env, reject="already exists")
        assert secret.read_bytes() == raw
        print("OK  Private streaming dump, literal credentials, expiry checks and manifest digest")

        second_admin, _, second_query = database(stack, work)
        restore = ["restore", "--config", write(work / "restore.json", {"database": second_admin})]
        valid = [*restore, "--input", secret, "--sha256", checksum]
        command(api, [*restore, "--input", secret], env, reject="requires --sha256")
        command(api, [*restore, "--input", secret, "--sha256", "z" * 64], env, reject="requires --sha256")
        command(api, [*restore, "--input", secret, "--sha256", "0" * 64], env, reject="checksum")
        link = work / "link.sql"
        link.symlink_to(secret)
        command(api, [*restore, "--input", link, "--sha256", checksum], env, reject="open restore input")
        fifo = work / "pipe"
        os.mkfifo(fifo)
        command(api, [*restore, "--input", fifo, "--sha256", checksum], env, reject="regular file")
        empty = write(work / "empty.sql", "")
        command(api, [*restore, "--input", empty, "--sha256", hashlib.sha256(b"").hexdigest()],
                env, reject="nonempty")
        assert not second_query("SHOW TABLES")
        second_query("CREATE TABLE edge_schema_migrations (original INT); INSERT INTO edge_schema_migrations VALUES (7)")
        command(api, valid, env, reject="target is not empty")
        assert second_query("SELECT original FROM edge_schema_migrations") == "7"
        second_query("DROP TABLE edge_schema_migrations; CREATE PROCEDURE original() SELECT 1")
        command(api, valid, env, reject="target is not empty")
        second_query("DROP PROCEDURE original")
        print("OK  Invalid snapshots, missing checksums, ledger-only and routine-only targets refused")

        with ThreadPoolExecutor(max_workers=2) as pool:
            attempts = list(pool.map(lambda _: run(api, valid, env), range(2)))
        assert sum(item.returncode == 0 for item in attempts) == 1, [r.stderr for r in attempts]
        assert sum("target is not empty" in item.stderr for item in attempts) == 1
        assert second_query(ledger) == expected
        assert second_query("SELECT COUNT(*) FROM backup_manifests") == "0"
        assert not list(work.glob(".edge-*"))
        print("OK  Serialized restore, schema validation and private temporary file cleanup")


if __name__ == "__main__":
    exercise()
