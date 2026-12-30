#!/usr/bin/env bash
# Run with local EdgeAPI and MariaDB images. No existing database is used.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(id -u) == 0 ]] || { echo 'Run as root on an isolated Docker test host.' >&2; exit 1; }
umask 077
root=$PWD
work=$(mktemp -d)
project="edgepanel$(openssl rand -hex 6)"
network="$project-db"
db_id=
net_id=
cleanup() {
  if [[ -n $net_id ]]; then
    for mode in tcp socket; do
      if [[ -f "$work/$mode/compose.yaml" ]]; then
        (cd "$work/$mode"; docker compose -f compose.yaml -p "$project-$mode" down) || true
      fi
    done
    if [[ -n $db_id ]]; then docker rm -f "$db_id" >/dev/null; fi
    docker network rm "$net_id" >/dev/null
  fi
  rm -r --one-file-system -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset EDGE_DB_HOST EDGE_DB_PORT EDGE_DB_NETWORK EDGE_DB_NAME EDGE_DB_MODE EDGE_DB_USER EDGE_DB_MIGRATOR_USER
unset EDGE_DB_CLIENT_IP EDGE_API_IMAGE
mkdir "$work/tls" "$work/socket-dir"
cd "$work/tls"
openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 1 \
    -subj /CN=Test-CA -keyout root.key -out root.pem 2>/dev/null
openssl req -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -subj /CN=mariadb \
    -keyout db.key -out db.csr 2>/dev/null
printf 'subjectAltName=DNS:mariadb\nextendedKeyUsage=serverAuth\n' > extensions
openssl x509 -req -in db.csr -CA root.pem -CAkey root.key -days 1 -set_serial 3 -extfile extensions -out db.pem 2>/dev/null
rm root.key
chmod 755 . "$work/socket-dir"
chmod 644 root.pem db.pem
mysql_uid=$(docker run --rm --pull never --entrypoint id mariadb:11.8 -u mysql)
chown "$mysql_uid" db.key
openssl rand -hex 32 > "$work/db-root-password"
net_id=$(docker network create "$network")
db_id=$(docker run --pull never -d --name "$project-mariadb" --network "$network" --network-alias mariadb \
    -v "$work/tls:/tls:ro" -v "$work/socket-dir:/run/mysqld" \
    -v "$work/db-root-password:/db-root-password:ro" -e MARIADB_ROOT_PASSWORD_FILE=/db-root-password \
    --tmpfs /var/lib/mysql:size=512m mariadb:11.8 --skip-name-resolve --require-secure-transport \
    --ssl-ca=/tls/root.pem --ssl-cert=/tls/db.pem --ssl-key=/tls/db.key --innodb-buffer-pool-size=64M)
for i in {1..50}; do
  if docker exec "$db_id" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then break; fi
  if [[ $i == 50 ]] || [[ $(docker inspect --format '{{.State.Running}}' "$db_id") != true ]]; then
    docker logs "$db_id" --tail 15
    exit 1
  fi
  sleep 1
done
for mode in tcp socket; do
  dest=$work/$mode
  mkdir "$dest"
  cd "$dest"
  cp "$root"/deploy/docker/1panel/{prepare.py,upgrade.py,init-db.sh,.env.example} "$root"/deploy/{keys.sh,install-node-alpine.sh,edge-api.single.json} .
  if [[ $mode == tcp ]]; then
    source_file=docker-compose.yml
    cp "$work/tls/root.pem" db-ca.pem
  else
    source_file=docker-compose.socket.yml
    ln -s "$work/socket-dir" db-socket
  fi
  sed -e "s/^EDGE_DB_NETWORK=.*/EDGE_DB_NETWORK=$network/" -e "s/^EDGE_DB_MODE=.*/EDGE_DB_MODE=$mode/" \
      -e "s/^EDGE_DB_NAME=.*/EDGE_DB_NAME=test_$mode/" -e "s/^EDGE_API_IMAGE=.*/EDGE_API_IMAGE=edgeplatform-api:local/" .env.example > .env
  # Check the shipped host mappings before substituting ephemeral test ports.
  for port in 8080 8081; do
    grep -Fq "127.0.0.1:$port" "$root/deploy/docker/1panel/$source_file"
  done
  if [[ $mode == tcp ]]; then
    # Verify the zero-script docker-compose.yml boots cleanly via migrate --bootstrap.
    sed -e '/container_name:/d' -e '/0.0.0.0:7443/d' \
        -e 's/pull_policy: missing/pull_policy: never/' \
        -e 's/\${EDGE_PORTAL_BIND:-127\.0\.0\.1:8080}:/127.0.0.1::/' \
        -e 's/\${EDGE_CONSOLE_BIND:-127\.0\.0\.1:8081}:/127.0.0.1::/' \
        -e 's/restart: unless-stopped/restart: "no"/' \
        "$root/deploy/docker/1panel/$source_file" > compose.yaml
    cat > .env <<ENV
EDGE_DB_NETWORK=$network
EDGE_DB_HOST=mariadb
EDGE_DB_PORT=3306
EDGE_DB_NAME=test_tcp
EDGE_DB_USER=edge_tcp
EDGE_DB_PASSWORD=smoke-test-password-123
EDGE_DB_TLS=local-plain
EDGE_API_IMAGE=edgeplatform-api:local
ENV
    docker exec -i "$db_id" mariadb -uroot -p"$(cat "$work/db-root-password")" <<SQL
CREATE DATABASE test_tcp DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER 'edge_tcp'@'%' IDENTIFIED BY 'smoke-test-password-123';
GRANT SELECT,INSERT,UPDATE,DELETE,CREATE,ALTER,REFERENCES ON test_tcp.* TO 'edge_tcp'@'%';
SQL
    export COMPOSE_PROJECT_NAME="$project-$mode"
    docker compose config -q
    docker compose up -d --wait --wait-timeout 45
    docker compose exec -T edge-api edge-api ready --config /etc/edge-api/server.json
    docker compose down -v
    rm compose.yaml
    echo "OK  1Panel zero-script tcp bootstrap, EdgeAPI readiness and cleanup"
    continue
  fi
  # Avoid production names, fixed host ports and public listeners during tests.
  sed -e "s@/opt/edgeplatform/@$dest/@g" -e '/container_name:/d' -e '/0.0.0.0:7443/d' \
      -e 's/pull_policy: missing/pull_policy: never/' -e 's/127\.0\.0\.1:808[01]:/127.0.0.1::/' -e 's/restart: unless-stopped/restart: "no"/' \
      "$root/deploy/docker/1panel/$source_file" > compose.yaml
  export COMPOSE_PROJECT_NAME="$project-$mode"
  if [[ $mode == tcp ]]; then
    for endpoint in EDGE_DB_HOST=127.0.0.1 EDGE_DB_HOST=mariadb:3306 EDGE_DB_PORT=65536; do
      if env "$endpoint" python3 prepare.py </dev/null 2>/dev/null; then exit 1; fi
    done
  fi
  [[ ! -e state ]]
  python3 prepare.py </dev/null
  [[ ! -e state/portal.conf && ! -e state/console.conf && ! -e state/api/smtp-password ]]
  if grep -Eq '"(smtp|origin|endpoints)"' state/api/server.json; then exit 1; fi
  [[ ! -e state/api/control && ! -e state/install-node-alpine.sh ]]
  python3 - <<'PYTHON'
import json
from pathlib import Path
cfg = json.loads(Path("state/api/server.json").read_text())
assert len(bytes.fromhex(cfg['cluster_id'])) == 32
assert cfg['portal']['listen'] == '0.0.0.0:8080' and cfg['portal']['tls'] is False
assert cfg['console']['listen'] == '0.0.0.0:8081' and cfg['console']['tls'] is False
assert cfg['control']['managed'] and cfg['control']['listen'] == '0.0.0.0:7443'
for key in ('portal','console','control'):
    assert not {'cert_file','key_file','origin','endpoints'}.intersection(cfg[key])
assert 'DEFAULT_ENDPOINTS = ""' in Path('state/api/install-node-alpine.sh').read_text()
PYTHON
  if [[ $mode == tcp ]]; then
    [[ ! -e db-socket ]]
    if grep -Eq 'mysqld|db-socket' compose.yaml state/api/server.json state/migrations/migrate.json; then exit 1; fi
    if bash init-db.sh "$project-unknown" 2>/dev/null; then exit 1; fi
    [[ -s state/create-db.sql ]]
  fi
  bash init-db.sh "$project-mariadb"
  [[ ! -e state/create-db.sql ]]
  docker compose config -q
  docker compose up -d --wait --wait-timeout 45
  docker compose exec -T edge-api edge-api ready --config /etc/edge-api/server.json
  for role in portal console; do
    port=8080
    if [[ $role == console ]]; then port=8081; fi
    addr=$(docker compose port edge-api "$port")
    probe=(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H "Host: $role.example.net" "http://$addr/readyz")
    [[ $("${probe[@]}" -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 192.0.2.31') == 200 ]]
    [[ $("${probe[@]}") == 421 ]]
    [[ $(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H "Host: renamed.$role.example.net" \
      -H 'X-Forwarded-Proto: https' "http://$addr/readyz") == 200 ]]
  done
  if [[ $mode == tcp ]]; then
    if docker compose exec -T -e "EDGE_DB_HOST=$project-mariadb" edge-api edge-api check-config --join --config /etc/edge-api/server.json > "$work/mismatch" 2>&1; then
      echo 'Accepted a MariaDB host outside the certificate' >&2
      exit 1
    fi
    grep -qi 'certificate' "$work/mismatch"
    # A 1Panel administrator can also provision the accounts separately.
    (
      mkdir "$work/existing"
      cp prepare.py keys.sh install-node-alpine.sh edge-api.single.json db-ca.pem .env "$work/existing/"
      cd "$work/existing"
      install -m 0600 "$dest/state/api/db-password" db-password
      if python3 prepare.py </dev/null 2>/dev/null; then exit 1; fi
      [[ ! -e state ]]
      install -m 0400 "$dest/state/migrations/db-password" migrator-password
      python3 prepare.py </dev/null
      [[ ! -e state/create-db.sql && ! -e state/db-target.json ]]
      cmp db-password state/api/db-password
      cmp migrator-password state/migrations/db-password
    )
  fi
  # The bootstrap grant only exists on first migration. Do not send the
  # credentials to a command line, a container log or the portal.
  python3 - "$(docker compose port edge-api 8081)" <<'PYTHON'
import http.client
import json
from pathlib import Path
import subprocess
import sys

path = Path("state/initial-admin/login.json")
assert path.stat().st_mode & 0o777 == 0o400
account = json.loads(path.read_text())
assert account['email'].endswith('@edge.invalid') and len(account['password']) >= 32
logs = subprocess.check_output(['docker', 'compose', 'logs', '--no-color'])
assert all(v.encode() not in logs for v in account.values())
host, port = sys.argv[1].split(':')
def call(url, body=None, extra=None):
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    headers = {'Host':'console.example.net', 'Origin':'https://console.example.net',
               'X-Forwarded-For':'192.0.2.31', 'X-Forwarded-Proto':'https', 'Content-Type':'application/json'}
    conn.request('POST' if body else 'GET', '/api/v1/admin/'+url, json.dumps(body) if body else None, headers | (extra or {}))
    res = conn.getresponse()
    assert res.status == 200, (url, res.status)
    data = json.loads(res.read())
    conn.close()
    return data, res.getheader('Set-Cookie')
session, cookie = call('auth/sessions', account)
assert session['status'] == 'authenticated' and 'challenge_id' not in session
user, _ = call('me', extra={'Cookie':cookie.split(';')[0]})
assert user['roles'] == ['superadmin'] and user['email_mfa'] is False
path.unlink()
print('OK  Random superadmin credentials, direct login without SMTP and log redaction')
PYTHON
  # Restore the previous 1Panel HTTP file layout, keeping the same writer
  # binding and CA. Import must work without either previous website name.
  docker compose stop edge-api
  cp compose.yaml "$source_file"
  bash keys.sh issue state/api/cluster control.example.test state/api/control
  chown -R 10001:10001 state/api/control
  python3 - <<'PYTHON'
import json
from pathlib import Path
path = Path("state/api/server.json")
cfg = json.loads(path.read_text())
Path("original-id").write_text(cfg.pop("cluster_id"))
del cfg["control"]["managed"], cfg["control"]["alpine_installer"]
cfg["control"].update(cert_file="/etc/edge-api/control/server.pem", key_file="/etc/edge-api/control/server.key")
path.write_text(json.dumps(cfg))
Path("state/api/install-node-alpine.sh").unlink()
PYTHON
  python3 upgrade.py
  if python3 upgrade.py 2>/dev/null; then exit 1; fi
  python3 - <<'PYTHON'
import json
from pathlib import Path
cfg = json.loads(Path("state/api/server.json").read_text())
assert cfg["cluster_id"] == Path("original-id").read_text() and cfg["control"]["managed"]
assert Path("state/server.before-domains.json").is_file()
PYTHON
  docker compose -f compose.yaml up -d --wait --wait-timeout 45
  docker compose -f compose.yaml exec -T edge-api edge-api check-config --join --config /etc/edge-api/server.json
  [[ ! -e state/initial-admin/login.json ]]
  docker compose -f compose.yaml down
  rm compose.yaml
  echo "OK  1Panel $mode migration, EdgeAPI readiness and both HTTP web backends"
done
