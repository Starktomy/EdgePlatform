#!/usr/bin/env bash
# Exercise the production worker without a private-origin exception. The
# globally scoped fixture addresses live only on this disconnected veth pair.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${EDGE_CDN_BIN:?set EDGE_CDN_BIN}"
python3 -c 'import os, aioquic; assert hasattr(os, "setns"), "CDN integration requires Python 3.12+"'
# Populate the Go cache before leaving the build network.
go build ./apps/api/cmd/edge-api ./apps/node/cmd/edge-node
go build -o /dev/null -tags=with_utls,badlinkname -ldflags=-checklinkname=0 ./apps/proxy/cmd/edge-proxy
unshare --net -- bash -es <<'INNER'
set -euo pipefail
ip link set lo up
ip link add cdn-edge type veth peer name cdn-origin
unshare --net -- sleep infinity &
origin=$!
trap 'kill "$origin" 2>/dev/null || true; wait "$origin" 2>/dev/null || true' EXIT
export EDGE_TEST_ORIGIN_NS="/proc/$origin/ns/net"
for i in {1..300}; do
    [[ $(readlink "$EDGE_TEST_ORIGIN_NS") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .01
done
kill -0 "$origin"
[[ $(readlink "$EDGE_TEST_ORIGIN_NS") != "$(readlink /proc/self/ns/net)" ]]
ip link set cdn-origin netns "$origin"
ip addr add 93.184.216.1/30 dev cdn-edge
ip link set cdn-edge up
nsenter --net="$EDGE_TEST_ORIGIN_NS" ip addr add 93.184.216.2/30 dev cdn-origin
nsenter --net="$EDGE_TEST_ORIGIN_NS" ip link set cdn-origin up
[[ -z $(ip route show default) && -z $(ip -6 route show default) ]]
for host in '127.0.0.1' '10.1.2.3' '[::1]' '169.254.169.254' '93.184.216.1'; do
    if output=$("$EDGE_CDN_BIN" --state /nonexistent --machine 01010101010101010101010101010101 \
        --listen 127.0.0.1:18443 --allow-origin "$host:80" 2>&1) ||
        [[ $output != *"non-local public IPs and ports"* ]]; then
        echo "Unexpected origin policy result for $host" >&2
        exit 1
    fi
done
echo "OK  CDN rejects private, loopback, link-local and local interface allowlist entries"
bash tools/dev.sh smoke
INNER
