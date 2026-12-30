"""Verify the standalone EdgeNode archive and its service unit."""
import hashlib
import os
from pathlib import Path
import subprocess
import shutil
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
        for script in ("install.sh", "upgrade.sh", "auto-update.sh", "rotate-keys.sh", "setup-systemd.py"):
            assert (release / script).stat().st_mode & 0o777 == 0o755
        assert (release / "edge_filter.bpf.o").read_bytes()[:4] == b"\x7fELF"
        assert (release / "security.example.json").exists()
        assert (release / "security.md").exists()
        assert (release / "THIRD_PARTY_NOTICES.md").read_bytes() == (ROOT / "apps/proxy/THIRD_PARTY_NOTICES.md").read_bytes()
        assert (release / "CRS-LICENSE").read_bytes() == (ROOT / "apps/cdn/crs/LICENSE").read_bytes()
        units = []
        for suffix in (".socket", "@.service", "-restore.service"):
            unit = work / ("edge-node-security" + suffix)
            content = (release / unit.name).read_text().replace("/opt/edge-node/current", str(release))
            unit.write_text(content)
            units.append(unit)
        for role in ("node", "proxy", "cdn", "router", "bird"):
            service = "edge-" + role
            unit = work / (service + ".service")
            content = (release / unit.name).read_text().replace("/opt/edge-node/current", str(release))
            if role != "node":
                assert "edge-node.service" not in content, "workers must survive a controller restart"
                assert "TemporaryFileSystem=/var/lib/edge-node:ro" in content
                if role in ("proxy", "cdn"):
                    assert f"BindPaths=/var/lib/edge-node/{role}\n" in content
                    assert "TemporaryFileSystem=/run/edge-bird:ro" in content
                if role == "bird":
                    assert "BindReadOnlyPaths=/var/lib/edge-node/bird" in content
            else:
                assert all(f"edge-{name}.service" not in content for name in ("bird", "router", "proxy", "cdn"))
            if role == "bird":
                content = content.replace("/usr/sbin/bird", shutil.which("bird") or "/usr/bin/false")
            else:
                assert (release / service).stat().st_mode & 0o777 == 0o755
            if role in ("node", "proxy", "cdn"):
                assert "CAP_NET_ADMIN" not in content
            unit.write_text(content)
            units.append(str(unit))
        subprocess.run(["systemd-analyze", "verify", "--man=no", *units], check=True)
        result = subprocess.run([str(release / "edge-node")], capture_output=True, timeout=5)
        assert result.returncode != 0
    print("OK  Standalone EdgeNode archive, checksums, permissions and systemd unit")


if __name__ == "__main__":
    os.umask(0o077)
    exercise()
