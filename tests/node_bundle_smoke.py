"""Verify the standalone EdgeNode archive and its service unit."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def exercise():
    arch = subprocess.check_output(["go", "env", "GOARCH"], text=True).strip()
    name = "edge-node-linux-" + arch
    archive = ROOT / "dist" / (name + ".tar.gz")
    assert archive.is_file()
    with TemporaryDirectory(prefix="edge-node-bundle-") as temporary:
        work = Path(temporary)
        with tarfile.open(archive) as package:
            entries = package.getmembers()
            for entry in entries:
                path = Path(entry.name)
                assert path.parts[0] == name and ".." not in path.parts
                assert entry.isdir() or entry.isfile()
                assert not path.name.endswith((".pem", ".key", ".token", ".cnf"))
            package.extractall(work, filter="data")
        release = work / name
        expected = {p.relative_to(release).as_posix() for p in release.rglob("*") if p.is_file()}
        expected.remove("SHA256SUMS")
        assert expected == {line[66:] for line in (release / "SHA256SUMS").read_text().splitlines()}
        for line in (release / "SHA256SUMS").read_text().splitlines():
            digest, relative = line.split("  ", 1)
            assert hashlib.sha256((release / relative).read_bytes()).hexdigest() == digest
        assert (release / "edge-node").stat().st_mode & 0o777 == 0o755
        assert (release / "edge-node.service").stat().st_mode & 0o777 == 0o644
        for script in ("install.sh", "upgrade.sh", "rotate-keys.sh"):
            assert (release / script).stat().st_mode & 0o777 == 0o755
        unit = work / "edge-node.service"
        unit.write_text((release / "edge-node.service").read_text().replace(
            "/opt/edge-node/current/edge-node", str(release / "edge-node")))
        subprocess.run(["systemd-analyze", "verify", "--man=no", str(unit)], check=True)
        result = subprocess.run([str(release / "edge-node")], capture_output=True, timeout=5)
        assert result.returncode != 0
    print("OK  Standalone EdgeNode archive, checksums, permissions and systemd unit")


if __name__ == "__main__":
    os.umask(0o077)
    exercise()
