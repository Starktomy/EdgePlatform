#!/usr/bin/env python3
"""Prepare a fresh EdgePlatform v1.0.0 single-host installation. No Docker actions."""
import getpass
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import warnings

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state"
ASSETS = ROOT if (ROOT / "keys.sh").is_file() else ROOT.parent.parent
API = 10001


def run(*args):
    subprocess.run(list(map(str, args)), check=True, stdout=subprocess.DEVNULL)


def save(path, value):
    if isinstance(value, dict):
        value = json.dumps(value, indent=2) + "\n"
    with path.open("x") as file:
        file.write(value)
    path.chmod(0o400)


def domain(prompt):
    name = input(prompt).strip().lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(name) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", name) or re.fullmatch(r"[0-9.]+", name):
        raise SystemExit("请输入完整域名，不带协议、端口或路径。")
    return name


def web_tls(tmp, api, portal, console):
    # Independent web origin trust. The temporary signing key is never mounted.
    ca, ca_key = api / "web-trust/ca.pem", tmp / "web-ca.key"
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-days", "3650", "-subj", "/CN=EdgePlatform local web CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", ca, "-keyout", ca_key)
    for role, host in (("portal", portal), ("console", console)):
        key, cert = api / (role + ".key"), api / (role + ".pem")
        req, ext = tmp / (role + ".csr"), tmp / (role + ".ext")
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=EdgePlatform local web", "-keyout", key, "-out", req)
        save(ext, f"subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\n"
                  "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
        run("openssl", "x509", "-req", "-in", req, "-CA", ca, "-CAkey", ca_key, "-set_serial",
            "0x01"+secrets.token_hex(16), "-days", "730", "-extfile", ext, "-out", cert)
        run("openssl", "verify", "-CAfile", ca, "-verify_hostname", host, "-purpose", "sslserver", cert)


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
    if STATE.exists() or STATE.is_symlink():
        raise SystemExit("state 已存在，已停止以保护已有数据和密钥。")
    if not os.isatty(0):
        raise SystemExit("请在交互式终端执行，密码将隐藏输入。")
    if not (ROOT / "db-socket/mysqld.sock").is_socket():
        raise SystemExit("找不到 db-socket/mysqld.sock，请先在 1Panel 的 MariaDB 添加 socket 目录挂载。")
    os.umask(0o077)
    portal = domain("客户站域名，例如 portal.example.net > ")
    console = domain("管理站域名，例如 console.example.net > ")
    control = domain("节点控制域名，例如 control.example.net > ")
    if len({portal, console, control}) < 3:
        raise SystemExit("请使用三个不同的域名。")
    relay = domain("SMTP 服务器域名，使用隐式 TLS 465 > ")
    sender = input("发件邮箱 > ").strip()
    if not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+", sender):
        raise SystemExit("请使用完整邮箱地址。")
    login = input("SMTP 用户名，回车使用发件邮箱 > ").strip() or sender
    warnings.simplefilter("error", getpass.GetPassWarning)
    password = getpass.getpass("SMTP 密码或授权码 > ")
    if not password.strip() or any(c in password for c in "\r\n\0"):
        raise SystemExit("SMTP 密码无效。")
    config = json.loads((ASSETS / "edge-api.single.json").read_text())
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".prepare-") as work:
        tmp = Path(work)
        state = tmp / "state"
        api, migr = state / "api", state / "migrations"
        for d in (api / "web-trust", migr):
            d.mkdir(parents=True)
        run("bash", ASSETS / "keys.sh", "init", api / "cluster")
        run("bash", ASSETS / "keys.sh", "issue", api / "cluster", control, api / "control")
        node_script(state, control)
        web_tls(tmp, api, portal, console)
        for role, host in (("portal", portal), ("console", console)):
            config[role].update(origin="https://"+host, trusted_proxy_ips=["172.29.243.1"])
        config["control"]["endpoints"] = [control+":7443"]
        config["smtp"].update(address=relay+":465", username=login, **{"from": sender})
        config["database"]["name"] = "edgeplatform"
        db = dict(config["database"], user="edge_migrator", password_file="/etc/edge-migrations/db-password")
        save(api / "server.json", config)
        save(api / "smtp-password", password)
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
                os.chown(path, API, API)
                path.chmod(0o700 if path.is_dir() else 0o400)
        for role, host, port in (("portal", portal, 18443), ("console", console, 19443)):
            save(state / (role + ".conf"), f"""location / {{
    proxy_pass https://127.0.0.1:{port};
    proxy_http_version 1.1;
    proxy_set_header Host {host};
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Connection "";
    proxy_ssl_server_name on;
    proxy_ssl_name {host};
    proxy_ssl_trusted_certificate /www/edgeplatform-web-ca.pem;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 2;
    proxy_cache off;
    proxy_redirect off;
}}
""")
        if STATE.exists() or STATE.is_symlink():
            raise SystemExit("state 已存在，已停止。")
        state.rename(STATE)
    print("已生成配置。请先在 1Panel 的 MariaDB 执行 state/create-db.sql，再创建编排和反向代理。")
    print(f"客户站 https://{portal}  管理站 https://{console}  控制地址 {control}:7443")
    print("请妥善备份 state 的配置和密钥，数据库需另做一致性备份。")


if __name__ == "__main__":
    prepare()
