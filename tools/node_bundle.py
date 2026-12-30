"""Build a self-contained Linux EdgeNode management package."""
from hashlib import sha256
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def install_mode(info):
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mode = 0o755 if info.isdir() or Path(info.name).name in {"edge-node", "edge-proxy", "edge-router", "edge-cdn", "install.sh", "upgrade.sh", "auto-update.sh", "rotate-keys.sh", "setup-systemd.py"} else 0o644
    return info


def build():
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux")
    arch = subprocess.check_output(["go", "env", "GOARCH"], text=True, env=env).strip()
    if arch not in ("amd64", "arm64"):
        raise ValueError("supported release architectures are amd64 and arm64")
    name = f"edge-node-linux-{arch}"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dist, prefix=".node-") as stage:
        output = Path(stage) / name
        output.mkdir()
        for name_go, module in (("edge-node", "node"), ("edge-router", "node"), ("edge-proxy", "proxy")):
            subprocess.run(
                # A controller-only commit must not change worker bytes through VCS metadata.
                ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", output / name_go, f"./apps/{module}/cmd/{name_go}"],
                cwd=ROOT, env=env, check=True,
            )
        target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "apps/cdn/target")).resolve()
        subprocess.run(["cargo", "build", "--locked", "--release", "--manifest-path", "apps/cdn/Cargo.toml",
                        "--target-dir", target], cwd=ROOT, check=True)
        binary = target / "release/edge-cdn"
        with binary.open("rb") as f:
            header = f.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != {"amd64": 62, "arm64": 183}.get(arch):
            raise ValueError("CDN executable does not match the target Linux architecture")
        shutil.copyfile(binary, output / "edge-cdn")
        multiarch = subprocess.check_output(["cc", "-dumpmachine"], text=True).strip()
        subprocess.run([os.environ.get("XDP_CLANG", "clang"), "-Wall", "-Werror", "-O2", "-g",
                        "-target", "bpfel", *shlex.split(os.environ.get("CPPFLAGS", "")),
                        "-I/usr/include/" + multiarch, "-c", "apps/node/bpf/edge_filter.bpf.c",
                        "-o", output / "edge_filter.bpf.o"], cwd=ROOT, check=True)
        for filename in ("edge-node-security.socket", "edge-node-security@.service",
                         "edge-node-security-restore.service", "security.example.json", "security.md", "edge-node.service", "edge-router.service", "edge-proxy.service", "edge-bird.service",
                         "edge-cdn.service", "edge-node.README.md", "install.sh", "upgrade.sh", "auto-update.sh", "edge-update@.service", "edge-update@.timer", "updates.md", "rotate-keys.sh", "setup-systemd.py"):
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
