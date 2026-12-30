#!/usr/bin/env python3
"""Migrate the previous 1Panel HTTP installation after stopping the old application."""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


def upgrade():
    root = Path(__file__).resolve().parent
    os.chdir(root)
    os.umask(0o077)
    if os.geteuid() or root.stat().st_uid or stat.S_IMODE(root.stat().st_mode) != 0o700:
        raise SystemExit("请在 root 独占的安装目录中执行，目录权限为 0700。")
    api = Path("state/api")
    path = api / "server.json"
    if any(p.is_symlink() or p.stat().st_uid for p in (api.parent, api, path)) or not path.is_file():
        raise SystemExit("无法确认旧版配置文件归属。")
    cfg = json.loads(path.read_text())
    if cfg.get("cluster_id") or cfg["control"].get("managed"):
        raise SystemExit("此安装已使用新版配置，请勿重复迁移。")
    backup = Path("state/server.before-domains.json")
    if backup.exists() or backup.is_symlink():
        raise SystemExit("旧配置备份已存在，请先核对迁移状态。")
    socket = bool(cfg["database"].get("socket"))
    compose = "docker-compose.socket.yml" if socket else "docker-compose.yml"
    command = ["docker", "compose", "-f", compose]
    if subprocess.check_output([*command, "ps", "--status", "running", "-q", "edge-api"]).strip():
        raise SystemExit("请先停止旧版 edge-api 再执行迁移。")
    installer = Path("install-node-alpine.sh").read_bytes()
    if b'DEFAULT_ENDPOINTS = ""' not in installer or b'DEFAULT_CA = ""' not in installer:
        raise SystemExit("缺少包内 Alpine 安装脚本模板。")
    # The application checks key versions, the machine CA and the previous
    # serving certificate. A retry cannot overwrite a stored control name.
    digest = subprocess.check_output([*command, "run", "--rm", "--no-deps", "-T", "edge-api",
                                      "import-1panel", "--config", "/etc/edge-api/server.json"], text=True).strip()
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise SystemExit("未能确认原有集群标识，原配置保持不变。")
    cfg["cluster_id"] = digest
    for key in ("cert_file", "key_file", "endpoints"):
        cfg["control"].pop(key, None)
    cfg["control"].update(managed=True, alpine_installer="/etc/edge-api/install-node-alpine.sh")
    with tempfile.TemporaryDirectory(dir=api.parent) as work:
        stage = Path(work)
        (stage / "server.json").write_text(json.dumps(cfg, indent=2) + "\n")
        (stage / "install-node-alpine.sh").write_bytes(installer)
        for name in ("server.json", "install-node-alpine.sh"):
            os.chown(stage / name, 0, 10001)
            (stage / name).chmod(0o640)
        os.replace(stage / "install-node-alpine.sh", api / "install-node-alpine.sh")
        os.link(path, backup)
        os.replace(stage / "server.json", path)
    print("原集群标识和控制地址已导入。请启动", compose, "并在平台设置核对节点控制域名。")


if __name__ == "__main__":
    upgrade()
