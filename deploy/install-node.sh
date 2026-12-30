#!/bin/sh
# Unified EdgeNode bootstrapper for Alpine Linux (OpenRC) and systemd Linux distributions.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

case "$*" in
    -h|--help)
        cat <<'HELP'
Usage: sh install-node.sh [--endpoints HOST:7443[,HOST:7443]] [--ca FILE]
  [--modules router,proxy,cdn] [--router-id IPv4]
  [--public-egress] [--cdn-listen IP:PORT] [--allow-origin IP:PORT ...] [--http3]
  [--archive FILE] [--token-file FILE]
  [--auto-update-url URL --auto-update-key FILE [--auto-update-channel NAME] [--auto-update-min-serial N]]
Default: controller only. Place the public machine-ca.pem and optional
enrollment.token in /root/edge-enroll, or use the personalized script and
enter the one-time token at the hidden prompt. Do not put tokens in argv.
HELP
        exit 0 ;;
esac
fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'Run as root.'

OS_KIND=""
if [ -f /etc/alpine-release ] && [ -f /run/openrc/softlevel ]; then
    OS_KIND=alpine
elif [ -d /run/systemd/system ]; then
    OS_KIND=linux
else
    fail 'Requires Alpine Linux (OpenRC) or a Linux distribution running systemd.'
fi

case "$(uname -m)" in x86_64|aarch64) ;; *) fail 'Supported architectures: amd64, arm64.' ;; esac

for file in /etc/edge-node /opt/edge-node/current /etc/init.d/edge-node /etc/systemd/system/edge-node.service; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        fail "Existing installation at $file. Use the upgrade or recovery procedure."
    fi
done

ensure_host_tools() {
    if [ "$OS_KIND" = alpine ]; then
        apk add --no-cache python3 bash ca-certificates coreutils curl diffutils findutils flock \
            openssl runuser setpriv shadow tar
        return
    fi
    missing=""
    command -v python3 >/dev/null 2>&1 || missing="$missing python3"
    command -v curl >/dev/null 2>&1 || missing="$missing curl"
    command -v openssl >/dev/null 2>&1 || missing="$missing openssl"
    command -v tar >/dev/null 2>&1 || missing="$missing tar"
    command -v flock >/dev/null 2>&1 || missing="$missing util-linux"
    if [ -n "$missing" ]; then
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates $missing
        elif command -v dnf >/dev/null 2>&1; then
            dnf install -y -q ca-certificates $missing
        elif command -v yum >/dev/null 2>&1; then
            yum install -y -q ca-certificates $missing
        else
            fail "Missing required tools ($missing) and no supported package manager found."
        fi
    fi
}

ensure_host_tools
umask 077
exec python3 -I - "$OS_KIND" "$@" <<'PYTHON'
import argparse
import base64
import fcntl
import getpass
import hashlib
import ipaddress
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import warnings

# The control plane fills these two public values. Never embed a token.
DEFAULT_ENDPOINTS = ""
DEFAULT_CA = ""
VERSION = "v1.0.2"
RELEASE = {
    ("alpine", "x86_64"): ("amd64", "818bf6aef4884bfd50ab6caa7e10f0bb422cde8e9bc81d8720d80a3d924171df"),
    ("alpine", "aarch64"): ("arm64", "5f1e744733323629027080b61064df14fcd098c4b8efd2a417b16b6b463aa328"),
    ("linux", "x86_64"): ("amd64", "0000000000000000000000000000000000000000000000000000000000000000"),
    ("linux", "aarch64"): ("arm64", "0000000000000000000000000000000000000000000000000000000000000000"),
}
MODULES = {"router", "cdn", "proxy"}
INPUT = Path("/root/edge-enroll")


def require(ok, msg):
    if not ok:
        raise SystemExit(msg)


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def protected(path, public=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and 0 < info.st_size <= 65536
                and not info.st_mode & (0o022 if public else 0o077), f"Unsafe input file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(65537)
    finally:
        os.close(fd)
    require(0 < len(data) <= 65536, f"Unsafe input file: {path}")
    return data


def ensure_file(path, data, public=False):
    if os.path.lexists(path):
        require(protected(path, public) == data, f"Refusing to replace {path}. Review the existing file.")
    else:
        with path.open("xb") as out:
            out.write(data)


def address(value):
    host, sep, port = value.rpartition(":")
    ip = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    require(sep and "%" not in host and not ip.is_multicast and port.isascii()
            and port.isdigit() and 0 < int(port) <= 65535, "Expected IP:port or [IPv6]:port.")
    return (f"[{ip}]" if ip.version == 6 else str(ip)) + ":" + str(int(port))


def parse_args():
    parser = argparse.ArgumentParser(prog="install-node.sh", allow_abbrev=False)
    parser.add_argument("os_kind", choices=("alpine", "linux"))
    parser.add_argument("--endpoints", default=DEFAULT_ENDPOINTS)
    parser.add_argument("--ca", type=Path)
    parser.add_argument("--modules", default="")
    parser.add_argument("--router-id")
    parser.add_argument("--cdn-listen", type=address, default="0.0.0.0:443")
    parser.add_argument("--allow-origin", action="append", type=address, default=[])
    parser.add_argument("--http3", action="store_true")
    parser.add_argument("--public-egress", action="store_true")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--auto-update-url")
    parser.add_argument("--auto-update-key", type=Path)
    parser.add_argument("--auto-update-channel", default="stable")
    parser.add_argument("--auto-update-min-serial", type=int, default=1)
    args = parser.parse_args()
    require(args.endpoints, "Supply --endpoints control.example.net:7443")
    modules = args.modules.split(",") if args.modules else []
    require(set(modules) <= MODULES and len(modules) == len(set(modules)), "Unknown or duplicate module.")
    require(("router" in modules) == bool(args.router_id), "Use --router-id only with the router module.")
    require(not args.public_egress or "proxy" in modules, "--public-egress needs the proxy module.")
    require(not (args.cdn_listen != "0.0.0.0:443" or args.allow_origin or args.http3) or "cdn" in modules,
            "CDN flags need the cdn module.")
    if args.auto_update_url or args.auto_update_key:
        require(args.auto_update_url and args.auto_update_key,
                "Provide both --auto-update-url and --auto-update-key.")
        require(re.fullmatch(r"https://[a-zA-Z0-9_.:-]+(/[a-zA-Z0-9._-]+)*", args.auto_update_url),
                "Invalid --auto-update-url.")
        require(re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", args.auto_update_channel),
                "Invalid --auto-update-channel.")
        require(args.auto_update_min_serial >= 1, "Invalid --auto-update-min-serial.")
    return args, modules


def install_linux_router_packages():
    if shutil.which("bird") and shutil.which("wg") and shutil.which("ss"):
        return
    if shutil.which("apt-get"):
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        run("apt-get", "update", "-qq", env=env)
        run("apt-get", "install", "-y", "-qq", "--no-install-recommends", "bird2", "iproute2", "wireguard-tools", env=env)
    elif shutil.which("dnf"):
        run("dnf", "install", "-y", "-q", "bird", "iproute", "wireguard-tools")
    elif shutil.which("yum"):
        run("yum", "install", "-y", "-q", "bird", "iproute", "wireguard-tools")
    else:
        raise SystemExit("Install bird2, iproute2 and wireguard-tools before enabling the router module.")


def prepare_modules(args, modules):
    if args.os_kind == "alpine":
        packages = ["iproute2-ss", "libgcc"] if modules else []
        if "router" in modules:
            packages += ["bird2", "iproute2", "wireguard-tools-wg"]
        if packages:
            run("apk", "add", "--no-cache", *packages)
    else:
        if modules and not shutil.which("ss"):
            install_linux_router_packages()
    if "router" in modules:
        rid = ipaddress.IPv4Address(args.router_id)
        require(not rid.is_unspecified and not rid.is_multicast, "Set a unique unicast IPv4 router ID.")
        if args.os_kind == "alpine":
            require(not any(Path("/etc/runlevels").glob("*/bird")), "Distribution bird service is enabled.")
        else:
            bird_state = subprocess.run(["systemctl", "is-active", "--quiet", "bird"], check=False).returncode
            require(bird_state != 0, "Distribution bird service is active. Plan a controlled handover.")
            install_linux_router_packages()
        for entry in Path("/proc").glob("[0-9]*"):
            try:
                exe = os.readlink(entry / "exe")
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            require(exe != "/usr/sbin/bird" and not exe.startswith("/usr/sbin/bird "),
                    "Running BIRD detected. Plan a controlled handover.")
    if "proxy" in modules:
        path = INPUT / "proxy.env"
        if args.public_egress or not os.path.lexists(path):
            flags = "--public-egress" if args.public_egress else "--allow-target 127.0.0.1:18080"
            ensure_file(path, f'EDGE_PROXY_ARGS="{flags}"\n'.encode())
    if "cdn" in modules:
        path = INPUT / "cdn.env"
        if args.cdn_listen != "0.0.0.0:443" or args.allow_origin or args.http3 or not os.path.lexists(path):
            flags = ["--machine", "@MACHINE_ID@", "--listen", args.cdn_listen]
            for origin in args.allow_origin:
                host, _ = origin.rsplit(":", 1)
                ip = ipaddress.ip_address(host.strip("[]"))
                require(ip.is_global and not ip.is_reserved and not getattr(ip, "ipv4_mapped", None)
                        and (ip.version == 4 or ip in ipaddress.ip_network("2000::/3")),
                        "Use a permitted public origin on a different machine.")
                flags.extend(["--allow-origin", origin])
            if args.http3:
                flags.append("--http3")
            ensure_file(path, ('EDGE_CDN_ARGS="' + " ".join(flags) + '"\n').encode())


def configure_auto_update(args):
    if not args.auto_update_url:
        return
    key_data = protected(args.auto_update_key, public=True)
    run("openssl", "pkey", "-pubin", "-noout", input=key_data, stdout=subprocess.DEVNULL)
    cfg_dir = Path("/etc/edge-node")
    ensure_file(cfg_dir / "update.pub", key_data, public=True)
    env_text = (
        f"EDGE_UPDATE_URL={args.auto_update_url}\n"
        f"EDGE_UPDATE_CHANNEL={args.auto_update_channel}\n"
        f"EDGE_UPDATE_MIN_SERIAL={args.auto_update_min_serial}\n"
    ).encode()
    ensure_file(cfg_dir / "update.env", env_text)
    if args.os_kind == "alpine":
        periodic = Path("/etc/periodic/daily")
        periodic.mkdir(parents=True, exist_ok=True)
        hook = periodic / "edge-node-update"
        hook.write_text("#!/bin/sh\nset -a\n. /etc/edge-node/update.env\nset +a\nexec /opt/edge-node/current/auto-update.sh node\n")
        hook.chmod(0o700)
    else:
        run("systemctl", "enable", "--now", "edge-update@node.timer")


def install():
    args, modules = parse_args()
    os_kind = args.os_kind
    if os_kind == "alpine":
        require(sys.version_info >= (3, 12) and hasattr(os, "unshare"), "Alpine with Python 3.12+ is required.")
    arch, digest = RELEASE[(os_kind, platform.machine())]
    if not args.archive:
        require(digest != "0" * 64, "Download the checksum-pinned install-node.sh from the GitHub release or pass --archive.")
    lock = open("/run/edge-node-bootstrap.lock", "a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if not Path("/opt").exists():
        Path("/opt").mkdir()
        Path("/opt").chmod(0o755)
    INPUT.mkdir(mode=0o700, exist_ok=True)
    info = INPUT.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
            "Expected a private root-owned /root/edge-enroll directory (0700).")
    ca = INPUT / "machine-ca.pem"
    data = protected(args.ca, public=True) if args.ca else DEFAULT_CA.encode()
    if not data:
        require(ca.exists(), "Supply the public machine CA with --ca /root/machine-ca.pem.")
        data = protected(ca, public=True)
    require(b"PRIVATE KEY" not in data, "Never copy the CA private key to a node.")
    run("openssl", "x509", "-noout", input=data, stdout=subprocess.DEVNULL)
    ensure_file(ca, data, public=True)

    name = f"edge-node-{os_kind}-{arch}"
    setup_name = "setup-openrc.py" if os_kind == "alpine" else "setup-systemd.py"
    with tempfile.TemporaryDirectory(prefix="edge-bootstrap-", dir="/opt") as tmp:
        archive = Path(tmp) / (name + ".tar.gz")
        if args.archive:
            require(stat.S_ISREG(args.archive.lstat().st_mode), "Expected a regular archive file.")
            shutil.copyfile(args.archive, archive)
            with archive.open("rb") as stream:
                actual_digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest != "0" * 64:
                require(actual_digest == digest, "Archive SHA-256 mismatch.")
            digest = actual_digest
        else:
            url = f"https://github.com/Starktomy/EdgePlatform/releases/download/{VERSION}/{archive.name}"
            run("curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                "--max-filesize", "268435456",
                "--retry", "3", "--connect-timeout", "15", "--max-time", "300", "-o", archive, url)
            with archive.open("rb") as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "Archive SHA-256 mismatch.")
        run("tar", "--no-same-owner", "-xzf", archive, "-C", tmp, name + "/" + setup_name)
        prepare_modules(args, modules)
        token = INPUT / "enrollment.token"
        if args.token_file:
            raw = protected(args.token_file).strip()
            ensure_file(token, raw)
        elif os.path.lexists(token):
            raw = protected(token).strip()
        else:
            warnings.simplefilter("error", getpass.GetPassWarning)
            raw = getpass.getpass("One-time enrollment token (hidden): ").strip().encode()
            ensure_file(token, raw)
        require(re.fullmatch(rb"[-_a-zA-Z0-9]{43}", raw)
                and base64.urlsafe_b64encode(base64.urlsafe_b64decode(raw + b"=")) == raw + b"=",
                "Expected a valid one-time enrollment token.")
        cmd = [sys.executable, "-I", Path(tmp) / name / setup_name, "node",
               archive, VERSION, INPUT, "--endpoints", args.endpoints, "--modules", args.modules]
        if args.router_id:
            cmd.extend(["--router-id", args.router_id])
        run(*cmd, env=dict(os.environ, EDGE_RELEASE_SHA256=digest))
    configure_auto_update(args)
    if os_kind == "alpine":
        run("rc-service", "edge-node", "ready")
    else:
        run("systemctl", "is-active", "--quiet", "edge-node.service")
    print("Installed EdgeNode", VERSION, f"({os_kind}/{arch})", "with", args.modules or "controller only")
    print("Check the new session and a probe receipt in EdgeConsole.")


try:
    install()
except (ValueError, OSError, subprocess.CalledProcessError, getpass.GetPassWarning) as exc:
    sys.exit(f"Bootstrap stopped: {exc}")
PYTHON
