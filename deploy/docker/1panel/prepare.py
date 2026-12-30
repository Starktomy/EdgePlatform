#!/usr/bin/env python3
"""Prepare a fresh EdgePlatform single-host installation. No Docker actions."""
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state"
ASSETS = ROOT if (ROOT / "keys.sh").is_file() else ROOT.parent.parent
API = 10001
DOMAIN_KEYS = ("EDGE_PORTAL_DOMAIN", "EDGE_CONSOLE_DOMAIN", "EDGE_CONTROL_DOMAIN")


def run(*args):
    subprocess.run(list(map(str, args)), check=True, stdout=subprocess.DEVNULL)


def save(path, value):
    if isinstance(value, dict):
        value = json.dumps(value, indent=2) + "\n"
    with path.open("x") as file:
        file.write(value)
    path.chmod(0o400)


def domains():
    # Read only literal DNS names. Never source a shell file as root.
    values = {}
    env = ROOT / ".env"
    if env.is_symlink() or (env.exists() and not env.is_file()):
        raise SystemExit(".env 必须为普通文件。")
    if env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.strip().removeprefix("export ").partition("=")
            key = key.strip()
            if not sep or key not in DOMAIN_KEYS:
                continue
            if key in values:
                raise SystemExit(f".env 中重复定义了 {key}。")
            value = re.split(r"\s+#", value.strip(), maxsplit=1)[0].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[key] = value
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    names = []
    for key in DOMAIN_KEYS:
        name = os.environ.get(key, values.get(key, "")).strip().lower()
        if not name:
            raise SystemExit(f"请在环境变量或同目录 .env 中设置 {key}。")
        if len(name) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", name) or re.fullmatch(r"[0-9.]+", name):
            raise SystemExit(f"{key} 必须为完整域名，不带协议、端口或路径。")
        names.append(name)
    if len(set(names)) != len(names):
        raise SystemExit("客户站、管理站和节点控制必须使用三个不同的域名。")
    return names


def node_script(state, control):
    script = (ASSETS / "install-node-alpine.sh").read_text()
    defaults = {"DEFAULT_CA": (state / "api/cluster/machine-ca.pem").read_text(),
                "DEFAULT_ENDPOINTS": control + ":7443"}
    for key, value in defaults.items():
        line = key + ' = ""'
        if script.count(line) != 1 or "PRIVATE KEY" in value:
            raise SystemExit("Invalid node installer template or public CA")
        script = script.replace(line, key + " = " + json.dumps(value))
    save(state / "install-node-alpine.sh", script)
    (state / "install-node-alpine.sh").chmod(0o700)


def prepare():
    if os.geteuid() != 0:
        raise SystemExit("请用 root 运行。")
    root_info = ROOT.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0 or root_info.st_mode & 0o077:
        raise SystemExit("安装目录必须为 root 独占且权限 0700。")
    if STATE.exists() or STATE.is_symlink():
        raise SystemExit("state 已存在，已停止以保护已有数据和密钥。")
    _, _, control = domains()
    if not (ROOT / "db-socket/mysqld.sock").is_socket():
        raise SystemExit("找不到 db-socket/mysqld.sock，请先在 1Panel 的 MariaDB 添加 socket 目录挂载。")
    os.umask(0o077)
    config = json.loads((ASSETS / "edge-api.single.json").read_text())
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".prepare-") as work:
        tmp = Path(work)
        state = tmp / "state"
        api, migr = state / "api", state / "migrations"
        for d in (api, migr):
            d.mkdir(parents=True)
        run("bash", ASSETS / "keys.sh", "init", api / "cluster")
        run("bash", ASSETS / "keys.sh", "issue", api / "cluster", control, api / "control")
        node_script(state, control)
        # The private listeners are HTTP only. Compose supplies the public
        # names at runtime and the operator manages the reverse proxy.
        for role in ("portal", "console"):
            config[role].pop("origin", None)
            config[role].pop("cert_file", None)
            config[role].pop("key_file", None)
            config[role].update(tls=False,
                                 listen="0.0.0.0:" + ("8080" if role == "portal" else "8081"),
                                 trusted_proxy_ips=["127.0.0.1", "172.29.243.1"])
        config["control"].pop("endpoints", None)
        config.pop("smtp", None)
        config["database"]["name"] = "edgeplatform"
        db = dict(config["database"], user="edge_migrator", password_file="/etc/edge-migrations/db-password")
        save(api / "server.json", config)
        save(migr / "migrate.json", {"database": db})
        service_pw, migrate_pw = secrets.token_hex(32), secrets.token_hex(32)
        save(api / "db-password", service_pw)
        save(migr / "db-password", migrate_pw)
        sql = ("CREATE DATABASE edgeplatform DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;\n"
               f"CREATE USER 'edge_service'@'localhost' IDENTIFIED BY '{service_pw}';\n"
               f"CREATE USER 'edge_migrator'@'localhost' IDENTIFIED BY '{migrate_pw}';\n"
               "GRANT SELECT,INSERT,UPDATE,DELETE ON edgeplatform.* TO 'edge_service'@'localhost';\n"
               "GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,ALTER,REFERENCES ON edgeplatform.* TO 'edge_migrator'@'localhost';\n")
        save(state / "create-db.sql", sql)
        for folder in (api, migr):
            for path in [folder, *folder.rglob("*")]:
                if path.is_dir():
                    os.chown(path, 0, API)
                    path.chmod(0o750)
                elif path.suffix == ".key" or path.name.endswith("-password"):
                    os.chown(path, API, API)
                    path.chmod(0o400)
                else:
                    os.chown(path, 0, API)
                    path.chmod(0o640)
        if STATE.exists() or STATE.is_symlink():
            raise SystemExit("state 已存在，已停止。")
        state.rename(STATE)
    print("已生成配置。请先在 1Panel 的 MariaDB 执行 state/create-db.sql，再创建编排和反向代理。")
    print("客户站 http://127.0.0.1:18443  管理站 http://127.0.0.1:19443")
    print(f"节点控制 {control}:7443（mTLS gRPC）")
    print("创建超级管理员后，在管理站首次配置邮件。安装目录无需保存 SMTP 密码。")
    print("请妥善备份 state 的配置和密钥，数据库需另做一致性备份。")


if __name__ == "__main__":
    prepare()
