"""Reproduce the read-only CDN rule package from trusted upstream git trees."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zlib

CRS = "4e35c7cbd92487a2c98d5dda0ed8178965f24775"
ENGINE = "f240a18a20decdf01174439dbaddce8f7a0201a7"
OUTPUT = Path(__file__).resolve().parents[2] / "apps/cdn/crs"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def package(crs, engine):
    paths = git(crs, "ls-tree", "--name-only", "-r", CRS, "rules").decode().splitlines()
    names = ["LICENSE", "crs-setup.conf.example"] + [n for n in paths if n.endswith((".conf", ".data"))]
    files = {name: git(crs, "show", CRS + ":" + name).decode() for name in names}
    files["unicode.mapping"] = git(engine, "show", ENGINE + ":tests/data/unicode.mapping").decode()
    data = json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    OUTPUT.mkdir(exist_ok=True)
    (OUTPUT / "LICENSE").write_text(files["LICENSE"])
    (OUTPUT / "4.25.3.json.zlib").write_bytes(zlib.compress(data, 9))
    (OUTPUT / "SHA256").write_text(hashlib.sha256(data).hexdigest() + "\n")
    (OUTPUT / "manifest").write_text("".join(
        hashlib.sha256(v.encode()).hexdigest() + "  " + k + "\n" for k, v in sorted(files.items())
    ))


if __name__ == "__main__":
    package(*sys.argv[1:])
