"""Build a Linux EdgeNode package for glibc/systemd or musl/OpenRC."""
import argparse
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
    scripts = {"edge-node", "edge-proxy", "edge-router", "edge-cdn", "install.sh", "upgrade.sh",
               "auto-update.sh", "rotate-keys.sh", "setup-systemd.py", "setup-openrc.py", "openrc-launch.py"}
    info.mode = 0o755 if info.isdir() or Path(info.name).name in scripts else 0o644
    return info


def build(alpine_cdn=None):
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux")
    arch = subprocess.check_output(["go", "env", "GOARCH"], text=True, env=env).strip()
    if arch not in ("amd64", "arm64"):
        raise ValueError("supported release architectures are amd64 and arm64")
    platform = "alpine" if alpine_cdn else "linux"
    name = f"edge-node-{platform}-{arch}"
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=dist, prefix=".node-") as stage:
        output = Path(stage) / name
        output.mkdir()
        for name_go, module in (("edge-node", "node"), ("edge-router", "node"), ("edge-proxy", "proxy")):
            # The pinned sing-box kTLS adapter needs the upstream linker flag.
            tags = ["-tags=with_utls,badlinkname"] if module == "proxy" else []
            ldflags = "-s -w -checklinkname=0" if module == "proxy" else "-s -w"
            subprocess.run(
                # A controller-only commit must not change worker bytes through VCS metadata.
                ["go", "build", *tags, "-trimpath", "-buildvcs=false", f"-ldflags={ldflags}", "-o", output / name_go, f"./apps/{module}/cmd/{name_go}"],
                cwd=ROOT, env=env, check=True,
            )
        if alpine_cdn:
            binary = alpine_cdn.resolve(strict=True)
            interpreter = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
            headers = subprocess.check_output(["readelf", "-l", binary], text=True)
            if f"/lib/ld-musl-{interpreter}.so.1]" not in headers:
                raise ValueError("Expected the Alpine musl CDN worker")
        else:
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
        if alpine_cdn:
            services = ("edge.openrc", "openrc-launch.py", "edge-node-security.openrc", "edge-security.rsyslog.conf")
            shutil.copyfile(ROOT / "deploy/setup-systemd.py", output / "setup-openrc.py")
        else:
            services = ("edge-node-security.socket", "edge-node-security@.service", "edge-node-security-restore.service",
                        "edge-node.service", "edge-router.service",
                        "edge-proxy.service", "edge-bird.service", "edge-cdn.service", "edge-update@.service",
                        "edge-update@.timer", "setup-systemd.py")
        for filename in (*services, "security.example.json", "security.md", "edge-node.README.md", "install.sh", "upgrade.sh",
                         "auto-update.sh", "updates.md", "rotate-keys.sh"):
            (output / filename).write_bytes((ROOT / "deploy" / filename).read_bytes())
        # Ship the embedded components' existing notices with both libc variants.
        shutil.copyfile(ROOT / "apps/proxy/THIRD_PARTY_NOTICES.md", output / "THIRD_PARTY_NOTICES.md")
        shutil.copyfile(ROOT / "apps/cdn/crs/LICENSE", output / "CRS-LICENSE")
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alpine-cdn", type=Path, help="use a native musl worker to build the Alpine package")
    build(parser.parse_args().alpine_cdn)
