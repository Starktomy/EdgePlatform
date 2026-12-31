#!/usr/bin/env bash
# Exercise the database-backed suites without a system socket or a TCP listener.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
base=${MARIADB_BASEDIR:-/usr}
# Keep setup-go ahead of the runner's distribution toolchain in PATH.
export MARIADB_BIN="$base/bin/mariadb" MARIADB_DUMP_BIN="$base/bin/mariadb-dump"
dir=$(mktemp -d)
pid=
cleanup() {
    if [[ -n $pid ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -r --one-file-system -- "$dir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
export TEST_DB_SOCKET="$dir/db.sock" TEST_DB_USER=root
args=(--no-defaults --basedir="$base" --datadir="$dir/data" --tmpdir="$dir" --skip-networking
      --innodb-buffer-pool-size=64M --innodb-log-file-size=16M)
# The temporary root login is reachable only via this user's private directory.
"$base/bin/mariadb-install-db" "${args[@]}" --skip-test-db --auth-root-authentication-method=normal > /dev/null
"$base/sbin/mariadbd" "${args[@]}" --user="$(id -un)" --socket="$TEST_DB_SOCKET" \
    --pid-file="$dir/db.pid" --log-error="$dir/server.log" &
pid=$!
client=("$base/bin/mariadb" --no-defaults --protocol=socket --socket="$TEST_DB_SOCKET" -uroot -NB)
for i in {1..300}; do
    if "${client[@]}" -e 'SELECT 1' >/dev/null 2>&1; then break; fi
    if ! kill -0 "$pid" 2>/dev/null || [[ $i == 300 ]]; then
        cat "$dir/server.log" >&2
        exit 1
    fi
    sleep 0.1
done
[[ $(cat "$dir/db.pid") == "$pid" ]]
if [[ $# == 1 && $1 == --api-package ]]; then
    EDGE_NODE_ARCHIVES="$PWD/dist" python3 tests/api_bundle_smoke.py
elif [[ $# == 0 ]]; then
    make schema api-db-test backup-smoke
    # Build first so a cold Go cache cannot expire the two-minute test grant.
    go test -c -tags=with_utls,badlinkname -ldflags=-checklinkname=0 \
        -o "$dir/singbox.test" ./apps/proxy/internal/singbox
    export EDGE_SINGBOX_MATRIX_DIR="$dir/matrix"
    mkdir "$EDGE_SINGBOX_MATRIX_DIR"
    EDGE_FLEET_TEST_SOCKET="$TEST_DB_SOCKET" EDGE_SUBSCRIPTION_TEST_SOCKET="$TEST_DB_SOCKET" \
        go test -count=1 -run '^TestCompilerCoversAllSubscriptionProtocols$' ./apps/api/internal/provision
    "$dir/singbox.test" -test.v -test.run '^TestAPIProtocolMatrix$' -test.timeout=1m
else
    echo "usage: bash tests/mariadb_ci.sh [--api-package]" >&2
    exit 2
fi
