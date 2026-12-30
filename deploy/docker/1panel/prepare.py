#!/usr/bin/env python3
"""Prepare a fresh EdgePlatform single-host installation. Inspect the existing database network without modifying it."""
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state"
ASSETS = ROOT if (ROOT / "keys.sh").is_file() else ROOT.parent.parent
API = 10001
DOMAIN_KEYS = ("EDGE_PORTAL_DOMAIN", "EDGE_CONSOLE_DOMAIN", "EDGE_CONTROL_DOMAIN")
DB_KEYS = ("EDGE_DB_MODE", "EDGE_DB_HOST", "EDGE_DB_PORT", "EDGE_DB_NETWORK",
           "EDGE_DB_NAME", "EDGE_DB_USER", "EDGE_DB_MIGRATOR_USER", "EDGE_DB_CLIENT_IP")


def run(*args):
    subprocess.run(list(map(str, args)), check=True, stdout=subprocess.DEVNULL)


def save(path, value):
    if isinstance(value, dict):
        value = json.dumps(value, indent=2) + "\n"
    with path.open("x") as file:
        file.write(value)
    path.chmod(0o400)


def environment():
    # Read only literal deployment values. Never source a shell file as root.
    keys = DOMAIN_KEYS + DB_KEYS
    values = {}
    env = ROOT / ".env"
    if env.is_symlink() or (env.exists() and not env.is_file()):
        raise SystemExit(".env 必须为普通文件。")
    if env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            key, sep, value = line.strip().removeprefix("export ").partition("=")
            key = key.strip()
            if not sep or key not in keys:
                continue
            if key in values:
                raise SystemExit(f".env 中重复定义了 {key}。")
            value = re.split(r"\s+#", value.strip(), maxsplit=1)[0].strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[key] = value
    values.update({key: os.environ[key] for key in keys if key in os.environ})
    return values


def domains(values):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    names = []
    for key in DOMAIN_KEYS:
        name = values.get(key, "").strip().lower()
        if not name:
            raise SystemExit(f"请在环境变量或同目录 .env 中设置 {key}。")
        if len(name) > 253 or not re.fullmatch(label + r"(?:\." + label + r")+", name) or re.fullmatch(r"[0-9.]+", name):
            raise SystemExit(f"{key} 必须为完整域名，不带协议、端口或路径。")
        names.append(name)
    if len(set(names)) != len(names):
        raise SystemExit("客户站、管理站和节点控制必须使用三个不同的域名。")
    return names


def database_network(values):
    mode = values.get("EDGE_DB_MODE", "tcp")
    if mode == "socket":
        if not (ROOT / "db-socket/mysqld.sock").is_socket():
            raise SystemExit("找不到 db-socket/mysqld.sock。")
        return None, "172.29.243.1", "localhost"
    if mode != "tcp":
        raise SystemExit("EDGE_DB_MODE 必须为 tcp 或 socket。")
    host = values.get("EDGE_DB_HOST", "").strip().lower()
    port = values.get("EDGE_DB_PORT") or "3306"
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535:
        raise SystemExit("EDGE_DB_PORT 必须是 1 到 65535 的端口号。")
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(host) > 253 or not re.fullmatch(label + r"(?:\." + label + r")*", host) or host == "localhost":
            raise SystemExit("请将 EDGE_DB_HOST 设为容器可达的数据库主机名或 IP。")
    else:
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified or "%" in host:
            raise SystemExit("EDGE_DB_HOST 必须是容器可达的数据库地址。")
    network = values.get("EDGE_DB_NETWORK") or "1panel-network"
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", network):
        raise SystemExit("EDGE_DB_NETWORK 必须是有效的 Docker 网络名。")
    result = subprocess.run(["docker", "network", "inspect", "--format", "{{json .IPAM.Config}}", network],
                            capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise SystemExit("找不到 EDGE_DB_NETWORK 指定的网络。请使用 docker network ls 核对名称。")
    for item in json.loads(result.stdout) or []:
        if not item.get("Gateway") or not item.get("Subnet"):
            continue
        subnet = ipaddress.ip_network(item["Subnet"])
        gateway = ipaddress.ip_address(item["Gateway"])
        if subnet.version == 4 and gateway in subnet:
            # Limit generated MariaDB accounts to this bridge or the specified
            # source address as seen by a remote database after NAT.
            source = f"{subnet.network_address}/{subnet.netmask}"
            if values.get("EDGE_DB_CLIENT_IP"):
                try:
                    client = ipaddress.ip_address(values["EDGE_DB_CLIENT_IP"])
                except ValueError:
                    raise SystemExit("EDGE_DB_CLIENT_IP 必须是数据库看到的客户端 IP 地址。") from None
                if client.is_unspecified or client.is_multicast or "%" in str(client):
                    raise SystemExit("EDGE_DB_CLIENT_IP 必须是有效的单播地址。")
                source = str(client)
            return network, str(gateway), source
    raise SystemExit("数据库网络需要 IPv4 子网和网关。")


def database_files(values, state, api, migr, network, source):
    name = values.get("EDGE_DB_NAME", "edgeplatform")
    user = values.get("EDGE_DB_USER", "edge_service")
    migrator = values.get("EDGE_DB_MIGRATOR_USER", "edge_migrator")
    for ident in (name, user, migrator):
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}", ident):
            raise SystemExit("数据库和账号名称只能使用字母、数字、下划线或非首位的短横线。")
    if user == migrator or "root" in (user.lower(), migrator.lower()):
        raise SystemExit("请为运行与迁移分别提供独立的非 root 账号。")
    db = dict(name=name, user=user, password_file="/etc/edge-api/db-password")
    if not network:
        db["socket"] = "/run/mysqld/mysqld.sock"
    migration = dict(db, user=migrator, password_file="/etc/edge-migrations/db-password")
    ca = ROOT / "db-ca.pem"
    if network and (ca.exists() or ca.is_symlink()):
        if ca.is_symlink() or not ca.is_file() or ca.stat().st_size > 1024 * 1024:
            raise SystemExit("db-ca.pem 必须是 PEM 格式的 CA 公共证书。")
        try:
            pem = ca.read_text(encoding="ascii")
            if "PRIVATE KEY" in pem:
                raise SystemExit("db-ca.pem 不能包含私钥。")
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem)
        except (ValueError, ssl.SSLError):
            raise SystemExit("db-ca.pem 必须是 PEM 格式的 CA 公共证书。") from None
        for folder, section, prefix in ((api, db, "edge-api"), (migr, migration, "edge-migrations")):
            save(folder / "db-ca.pem", pem)
            section["ca_file"] = f"/etc/{prefix}/db-ca.pem"
    save(migr / "migrate.json", {"database": migration})
    files = [ROOT / "db-password", ROOT / "migrator-password"]
    if any(path.exists() or path.is_symlink() for path in files):
        passwords = []
        for path in files:
            if path.is_symlink() or not path.is_file():
                raise SystemExit("复用已有账号需要同时提供 db-password 和 migrator-password。")
            info = path.stat()
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600) or info.st_size > 4096:
                raise SystemExit(f"{path.name} 需由 root 持有，权限 0600 或 0400。")
            password = path.read_text().removesuffix("\n")
            if not password or any(c in password for c in "\r\n\0"):
                raise SystemExit(f"{path.name} 的内容无效。")
            passwords.append(password)
        service_pw, migrate_pw = passwords
    else:
        service_pw, migrate_pw = secrets.token_hex(32), secrets.token_hex(32)
        requirement = " REQUIRE SSL" if network else ""
        pattern = name.replace("_", r"\_")
        sql = (f"CREATE DATABASE `{name}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;\n"
               f"CREATE USER '{user}'@'{source}' IDENTIFIED BY '{service_pw}'{requirement};\n"
               f"CREATE USER '{migrator}'@'{source}' IDENTIFIED BY '{migrate_pw}'{requirement};\n"
               f"GRANT SELECT,INSERT,UPDATE,DELETE ON `{pattern}`.* TO '{user}'@'{source}';\n"
               f"GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,ALTER,REFERENCES ON `{pattern}`.* TO '{migrator}'@'{source}';\n")
        save(state / "create-db.sql", sql)
        if network:
            save(state / "db-target.json", {"network": network, "host": values["EDGE_DB_HOST"].strip().lower()})
    save(api / "db-password", service_pw)
    save(migr / "db-password", migrate_pw)
    return db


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
    values = environment()
    _, _, control = domains(values)
    network, gateway, source = database_network(values)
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
                                 trusted_proxy_ips=["127.0.0.1", gateway])
        config["control"].pop("endpoints", None)
        config.pop("smtp", None)
        config["database"] = database_files(values, state, api, migr, network, source)
        save(api / "server.json", config)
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
    if (STATE / "create-db.sql").exists():
        print("请先在目标 MariaDB 执行 state/create-db.sql，或使用 bash init-db.sh 容器名。")
    print("编排文件", "docker-compose.yml" if network else "docker-compose.socket.yml")
    print("客户站 http://127.0.0.1:18443  管理站 http://127.0.0.1:19443")
    print(f"节点控制 {control}:7443（mTLS gRPC）")
    print("创建超级管理员后，在管理站首次配置邮件。安装目录无需保存 SMTP 密码。")
    print("请妥善备份 state 的配置和密钥，数据库需另做一致性备份。")


if __name__ == "__main__":
    prepare()
