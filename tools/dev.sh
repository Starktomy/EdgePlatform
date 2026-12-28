#!/usr/bin/env bash
# Starts an isolated local development database and two HTTPS sites.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-dev}" in
    dev) ;;
    smoke|browser) export EDGE_PORTAL_PORT=0 EDGE_CONSOLE_PORT=0 ;;
    *) echo "Usage: tools/dev.sh [dev|smoke|browser]" >&2; exit 2 ;;
esac
: "${TEST_DB_SOCKET:?Set TEST_DB_SOCKET to an isolated MariaDB test socket}"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.24.12}"
client=("${MARIADB_BIN:-mariadb}" --no-defaults --socket="$TEST_DB_SOCKET" -u "${EDGE_DEV_DB_USER:-root}" -NB)
umask 077
export EDGE_DEV_DB="edge_dev_$(openssl rand -hex 8)"
export EDGE_DEV_DIR
EDGE_DEV_DIR="$(mktemp -d "${TMPDIR:-/tmp}/edge-dev.XXXXXXXX")"
dir=$EDGE_DEV_DIR
pid=
created=no
cleanup() {
    if [[ -n "$pid" ]]; then
        kill -TERM "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    fi
    if [[ "$created" == yes ]]; then
        "${client[@]}" -e "DROP DATABASE $EDGE_DEV_DB" || printf 'Test schema needs cleanup: %s\n' "$EDGE_DEV_DB" >&2
    fi
    rm -f "$dir"/{cert.pem,key.pem,staff-password,edge-api,mailbox.jsonl,api.log}
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
test -f apps/portal/dist/index.html && test -f apps/console/dist/index.html || { echo "Build both frontends with make web first" >&2; exit 1; }
go build -o "$dir/edge-api" ./apps/api/cmd/edge-api
openssl rand -hex 18 > "$dir/staff-password"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -out "$dir/cert.pem" -keyout "$dir/key.pem" 2>/dev/null
"${client[@]}" -e "CREATE DATABASE $EDGE_DEV_DB"
created=yes
"${client[@]}" "$EDGE_DEV_DB" < db/schema.sql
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
    cat "$dir/api.log" >&2
    exit 1
fi
"$dir/edge-api" dev &
pid=$!
wait "$pid"
pid=
