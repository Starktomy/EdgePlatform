#!/bin/sh
set -eu

STATE=${EDGE_STATE_DIR:-/var/lib/edge-node}
BIN_DIR=/opt/edge-node/current
CA_TARGET="$STATE/machine-ca.pem"
TOKEN_FILE=${EDGE_TOKEN_FILE:-$STATE/enrollment.token}
MODULES=${EDGE_MODULES:-cdn}

if [ ! -f "$STATE/agent.json" ]; then
    if [ -n "${EDGE_CA_FILE:-}" ] && [ -f "$EDGE_CA_FILE" ]; then
        cp "$EDGE_CA_FILE" "$CA_TARGET"
    elif [ -n "${EDGE_CA:-}" ]; then
        printf '%s\n' "$EDGE_CA" > "$CA_TARGET"
    fi
    [ -s "$CA_TARGET" ] || { echo "Missing machine CA ($CA_TARGET or EDGE_CA_FILE/EDGE_CA)" >&2; exit 1; }
    [ -n "${EDGE_ENDPOINTS:-}" ] || { echo "Missing EDGE_ENDPOINTS for first-time enrollment" >&2; exit 1; }
    [ -s "$TOKEN_FILE" ] || { echo "Missing enrollment token file ($TOKEN_FILE)" >&2; exit 1; }

    "$BIN_DIR/edge-node" enroll \
        --endpoints "$EDGE_ENDPOINTS" \
        --ca "$CA_TARGET" \
        --token-file "$TOKEN_FILE" \
        --state "$STATE"

    if [ -w "$TOKEN_FILE" ]; then
        rm -f -- "$TOKEN_FILE"
    fi
fi

pids=""
cleanup() {
    for p in $pids; do
        kill -TERM "$p" 2>/dev/null || true
    done
    wait || true
}
trap cleanup TERM INT

node_flags=""
IFS=','
for mod in $MODULES; do
    case "$mod" in
        cdn)
            mkdir -p "$STATE/cdn"
            # Word splitting on EDGE_CDN_ARGS is intentional for operator CLI flags.
            # shellcheck disable=SC2086
            "$BIN_DIR/edge-cdn" --state "$STATE/cdn" ${EDGE_CDN_ARGS:-} &
            pids="$pids $!"
            node_flags="$node_flags --cdn-state $STATE/cdn"
            ;;
        proxy)
            mkdir -p "$STATE/proxy"
            # shellcheck disable=SC2086
            "$BIN_DIR/edge-proxy" --state "$STATE/proxy" ${EDGE_PROXY_ARGS:-} &
            pids="$pids $!"
            node_flags="$node_flags --proxy-state $STATE/proxy"
            ;;
        "") ;;
        *)
            echo "Docker EdgeNode supports only cdn and proxy modules (got: $mod)" >&2
            exit 1
            ;;
    esac
done
unset IFS

# shellcheck disable=SC2086
"$BIN_DIR/edge-node" run --state "$STATE" $node_flags &
pids="$pids $!"
wait
