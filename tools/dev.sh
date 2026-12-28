#!/usr/bin/env bash
# Starts an isolated local development database, two HTTPS sites and two gRPC control processes.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-dev}" in
    dev)
        forward_http=${EDGE_FORWARD_HTTP_PORT:-18080}
        forward_socks=${EDGE_FORWARD_SOCKS_PORT:-18081}
        ;;
    smoke|browser)
        export EDGE_PORTAL_PORT=0 EDGE_CONSOLE_PORT=0 EDGE_CONTROL_PORT_1=0 EDGE_CONTROL_PORT_2=0
        read -r forward_http forward_socks < <(python3 -c 'import socket
with socket.socket() as http, socket.socket() as socks:
    for listener in (http, socks):
        listener.bind(("127.0.0.1", 0))
    print(http.getsockname()[1], socks.getsockname()[1])')
        ;;
    *) echo "Usage: tools/dev.sh [dev|smoke|browser]" >&2; exit 2 ;;
esac
if [[ ! "$forward_http" =~ ^[1-9][0-9]{3,4}$ || ! "$forward_socks" =~ ^[1-9][0-9]{3,4}$ ]] ||
    ((forward_http < 1024 || forward_socks < 1024 || forward_http > 65535 || forward_socks > 65535 || forward_http == forward_socks)); then
    echo "Choose distinct forward proxy ports between 1024 and 65535" >&2
    exit 2
fi
: "${TEST_DB_SOCKET:?Set TEST_DB_SOCKET to an isolated MariaDB test socket}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
client=("${MARIADB_BIN:-mariadb}" --no-defaults --socket="$TEST_DB_SOCKET" -u "${EDGE_DEV_DB_USER:-root}" -NB)
umask 077
export EDGE_DEV_DB="edge_dev_$(openssl rand -hex 8)"
export EDGE_DEV_DIR
EDGE_DEV_DIR="$(mktemp -d "${TMPDIR:-/tmp}/edge-dev.XXXXXXXX")"
dir=$EDGE_DEV_DIR
pid=
controls=()
created=no
cleanup() {
    if [[ -n "$pid" ]]; then
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    fi
    for control in "${controls[@]}"; do
        kill -TERM "$control" 2>/dev/null || :
        wait "$control" 2>/dev/null || :
    done
    if [[ "$created" == yes ]]; then
        "${client[@]}" -e "DROP DATABASE $EDGE_DEV_DB" || printf 'Test schema needs cleanup: %s\n' "$EDGE_DEV_DB" >&2
    fi
    rm -f "$dir"/{cert.pem,key.pem,staff-password,edge-api,mailbox.jsonl,api.log}
    rm -f "$dir"/{control-{1,2}.{addr,addr.tmp,pid,log},control.{csr,key,pem,ext},machine-ca.{pem,key},machine-password,edge-node,edge-proxy}
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
test -f apps/portal/dist/index.html && test -f apps/console/dist/index.html || { echo "Build both frontends with make web first" >&2; exit 1; }
go build -o "$dir/edge-api" ./apps/api/cmd/edge-api
go build -o "$dir/edge-node" ./apps/node/cmd/edge-node
go build -o "$dir/edge-proxy" ./apps/proxy/cmd/edge-proxy
openssl rand -hex 18 > "$dir/staff-password"
openssl rand -hex 18 > "$dir/machine-password"
openssl req -new -x509 -newkey ed25519 -nodes -days 3 -subj '/CN=Edge Local Machine CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$dir/machine-ca.key" -out "$dir/machine-ca.pem" 2>/dev/null
openssl req -new -newkey ed25519 -nodes -subj /CN=localhost \
    -keyout "$dir/control.key" -out "$dir/control.csr" 2>/dev/null
printf '%s\n' 'subjectAltName=DNS:localhost,IP:127.0.0.1' 'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$dir/control.ext"
openssl x509 -req -in "$dir/control.csr" -CA "$dir/machine-ca.pem" -CAkey "$dir/machine-ca.key" \
    -set_serial 1 -days 2 -extfile "$dir/control.ext" -out "$dir/control.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -out "$dir/cert.pem" -keyout "$dir/key.pem" 2>/dev/null
"${client[@]}" -e "CREATE DATABASE $EDGE_DEV_DB"
created=yes
"${client[@]}" "$EDGE_DEV_DB" < db/schema.sql
"${client[@]}" "$EDGE_DEV_DB" -e "INSERT INTO forward_control(id,http_port,socks_port) VALUES (1,$forward_http,$forward_socks)"
if [[ -z "${EDGE_CONTROL_SECRET:-}" && -z "${EDGE_SUBSCRIPTION_SECRET:-}" ]]; then
    EDGE_CONTROL_SECRET="$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '\n')"
    export EDGE_CONTROL_SECRET
fi
for n in 1 2; do
    "$dir/edge-api" control-dev "$n" > "$dir/control-$n.log" 2>&1 &
    controls+=("$!")
    echo "$!" > "$dir/control-$n.pid"
done
if [[ "${1:-dev}" != dev ]]; then
    "$dir/edge-api" dev > "$dir/api.log" 2>&1 &
    pid=$!
    for ((i=0;i<200;i++)); do
        if grep -qs 'Local test files' "$dir/api.log"; then
            if [[ "$1" == browser ]]; then
                node tests/browser/checkout.mjs "$dir"
            else
                python3 tests/http_smoke.py "$dir"
            fi
            exit 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then break; fi
        sleep .1
    done
    cat "$dir/api.log" "$dir"/control-*.log >&2
    exit 1
fi
"$dir/edge-api" dev &
pid=$!
wait "$pid"
pid=
