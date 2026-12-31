#!/bin/bash
set -euo pipefail
umask 077

STATE=${EDGE_STATE_DIR:-/var/lib/edge-node}
BIN_DIR=/opt/edge-node/current
CA_TARGET="$STATE/machine-ca.pem"
TOKEN_FILE=${EDGE_TOKEN_FILE:-$STATE/enrollment.token}
MODULES=${EDGE_MODULES:-cdn}

case "$MODULES" in
    cdn|proxy|cdn,proxy|proxy,cdn) ;;
    *) echo "Expected cdn, proxy or cdn,proxy" >&2; exit 1 ;;
esac
IFS=, read -r -a modules <<< "$MODULES"
# Worker flags are whitespace-separated argv. Never evaluate shell expressions.
IFS=$' \t\n' read -r -d '' -a cdn_args <<< "${EDGE_CDN_ARGS:-}" || true
IFS=$' \t\n' read -r -d '' -a proxy_args <<< "${EDGE_PROXY_ARGS:---allow-target 127.0.0.1:18082}" || true

if [ ! -f "$STATE/state.json" ]; then
    if [ -n "${EDGE_CA_FILE:-}" ] && [ -f "$EDGE_CA_FILE" ]; then
        cp "$EDGE_CA_FILE" "$CA_TARGET"
    elif [ -n "${EDGE_CA:-}" ]; then
        printf '%s\n' "$EDGE_CA" > "$CA_TARGET"
    elif [ -n "${EDGE_CA_URL:-}" ]; then
        curl -q -fsSL --proto =https --proto-redir =https --max-filesize 65536 -o "$CA_TARGET" "$EDGE_CA_URL"
    fi
    [ -s "$CA_TARGET" ] || { echo "Missing machine CA ($CA_TARGET or EDGE_CA_FILE/EDGE_CA/EDGE_CA_URL)" >&2; exit 1; }
    if [ -n "${EDGE_CA_SHA256:-}" ]; then
        ACTUAL_CA=$(sha256sum "$CA_TARGET" | awk '{print $1}')
        [ "$ACTUAL_CA" = "$EDGE_CA_SHA256" ] || { echo "Machine CA SHA-256 mismatch" >&2; exit 1; }
    fi
    [ -n "${EDGE_ENDPOINTS:-}" ] || { echo "Missing EDGE_ENDPOINTS for first-time enrollment" >&2; exit 1; }
    [ -s "$TOKEN_FILE" ] || { echo "Missing enrollment token file ($TOKEN_FILE)" >&2; exit 1; }

    enroll_flags=()
    if [[ ,$MODULES, == *,cdn,* ]]; then
        listen=
        http3=0
        skip_next=0
        for i in "${!cdn_args[@]}"; do
            if [ "$skip_next" -eq 1 ]; then
                skip_next=0
                continue
            fi
            case "${cdn_args[i]}" in
                --listen)
                    [[ -z $listen ]] || { echo 'Duplicate CDN listener' >&2; exit 1; }
                    listen=${cdn_args[i+1]:?Missing CDN listener}
                    skip_next=1
                    ;;
                --listen=*)
                    [[ -z $listen ]] || { echo 'Duplicate CDN listener' >&2; exit 1; }
                    listen=${cdn_args[i]#--listen=}
                    [[ -n $listen ]] || { echo 'Missing CDN listener' >&2; exit 1; }
                    ;;
                --http3)
                    [[ $http3 -eq 0 ]] || { echo 'Duplicate --http3' >&2; exit 1; }
                    http3=1
                    enroll_flags+=(--http3)
                    ;;
            esac
        done
        enroll_flags+=(--cdn-listen "${listen:-0.0.0.0:443}")
    fi
    "$BIN_DIR/edge-node" enroll \
        --endpoints "$EDGE_ENDPOINTS" \
        --ca "$CA_TARGET" \
        --token-file "$TOKEN_FILE" \
        --state "$STATE" "${enroll_flags[@]}"

    if [ -w "$TOKEN_FILE" ]; then
        rm -f -- "$TOKEN_FILE"
    fi
fi

MACHINE_ID=$("$BIN_DIR/edge-node" machine-id --state "$STATE")

pids=()
cleanup() {
    trap - EXIT INT TERM
    for pid in "${pids[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    wait || true
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

node_flags=()
for mod in "${modules[@]}"; do
    mkdir -p "$STATE/$mod"
    case "$mod" in
        cdn)
            machine=(--machine "$MACHINE_ID")
            for arg in "${cdn_args[@]}"; do
                case "$arg" in --machine|--machine=*) machine=() ;; esac
            done
            "$BIN_DIR/edge-cdn" --state "$STATE/cdn" "${machine[@]}" "${cdn_args[@]}" &
            ;;
        proxy)
            "$BIN_DIR/edge-proxy" --state "$STATE/proxy" "${proxy_args[@]}" &
            ;;
    esac
    pids+=("$!")
    node_flags+=("--$mod-state" "$STATE/$mod")
done

"$BIN_DIR/edge-node" run --state "$STATE" "${node_flags[@]}" &
pids+=("$!")
# These services should all run for the lifetime of the container.
if wait -n; then
    echo 'A required service unexpectedly stopped' >&2
    exit 1
else
    exit "$?"
fi
