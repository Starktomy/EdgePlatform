"""Build a self-contained Linux EdgeNode management package."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def install_mode(info):
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mode = 0o755 if info.isdir() or Path(info.name).name in {"edge-node", "install.sh", "upgrade.sh", "rotate-keys.sh"} else 0o644
    return info


def build():
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux")
    arch = subprocess.check_output(["go", "env", "GOARCH"], text=True, env=env).strip()
    name = f"edge-node-linux-{arch}"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dist, prefix=".node-") as stage:
        output = Path(stage) / name
        output.mkdir()
        subprocess.run(
            ["go", "build", "-trimpath", "-o", output / "edge-node", "./apps/node/cmd/edge-node"],
            cwd=ROOT,
            env=env,
            check=True,
        )
        for filename in ("edge-node.service", "edge-node.README.md", "install.sh", "upgrade.sh", "rotate-keys.sh"):
            (output / filename).write_bytes((ROOT / "deploy" / filename).read_bytes())
        files = sorted(f for f in output.rglob("*") if f.is_file())
        with (output / "SHA256SUMS").open("w") as sums:
            for file in files:
                sums.write(f"{sha256(file.read_bytes()).hexdigest()}  {file.relative_to(output)}\n")
        archive = Path(stage) / f"{name}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(output, arcname=name, filter=install_mode)
        destination = dist / archive.name
        os.replace(archive, destination)
        print(destination)


if __name__ == "__main__":
    build()
