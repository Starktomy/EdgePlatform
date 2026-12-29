"""Exercise the production backup and empty-target restore commands."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from replica_smoke import ROOT, database, write


def command(api, args, env):
    result = subprocess.run([api, *args], env=env, capture_output=True, text=True, timeout=60)
    if result.returncode:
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
        assert query("SELECT COUNT(*) FROM edge_schema_migrations") == "10"
        secret = write(work / "dump.sql", "")
        Path(secret).unlink()
        result = command(api, ["backup", "--config", write(work / "app.json", {"database": app}),
                              "--output", secret, "--expires", "24h"], env)
        assert "sha256=" in result.stdout
        raw = Path(secret).read_bytes()
        assert len(raw) > 1000 and hashlib.sha256(raw).hexdigest() in result.stdout
        assert Path(secret).stat().st_mode & 0o777 == 0o600
        assert query("SELECT COUNT(*) FROM backup_manifests WHERE state='verified'") == "1"

        second_admin, _, second_query = database(stack, work)
        restore_cfg = {"database": second_admin}
        checksum = hashlib.sha256(raw).hexdigest()
        command(api, ["restore", "--config", write(work / "restore.json", restore_cfg),
                      "--input", secret, "--sha256", checksum], env)
        assert second_query("SELECT COUNT(*) FROM edge_schema_migrations") == "10"
        assert second_query("SELECT COUNT(*) FROM backup_manifests") == "0"
        print("OK  Incremental migrations, verified logical backup and empty-target restore")


if __name__ == "__main__":
    exercise()
