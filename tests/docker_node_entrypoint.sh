#!/usr/bin/env bash
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
export EDGE_STATE_DIR="$root/edge state" EDGE_MODULES=cdn,proxy
mkdir -p "$EDGE_STATE_DIR"
touch "$EDGE_STATE_DIR/state.json"
sed "s|^BIN_DIR=.*|BIN_DIR=$root|" deploy/docker/edge-node/entrypoint.sh >"$root/start"
cat >"$root/edge-node" <<'MOCK'
#!/bin/bash
set -eu
if [[ ${1:-} == machine-id ]]; then echo abc123; exit; fi
name=${0##*/}
trap 'touch "$EDGE_STATE_DIR/$name.stopped"; exit 0' TERM
printf '%s\n' "$@" >"$EDGE_STATE_DIR/$name.args"
if [[ $1 == enroll ]]; then exit 31; fi
if [[ $name == edge-proxy ]]; then
    until [[ -s "$EDGE_STATE_DIR/edge-node.args" && -s "$EDGE_STATE_DIR/edge-cdn.args" ]]; do sleep .01; done
    exit 27
fi
while true; do sleep .05; done
MOCK
chmod +x "$root/edge-node"
ln -s edge-node "$root/edge-cdn"
ln -s edge-node "$root/edge-proxy"
export EDGE_CDN_ARGS='--listen 127.0.0.1:18443 --http3'
if timeout 10 bash "$root/start"; then exit 1; else [[ $? == 27 ]]; fi
state=$EDGE_STATE_DIR
diff -u <(printf '%s\n' run --state "$state" --cdn-state "$state/cdn" --proxy-state "$state/proxy") "$state/edge-node.args"
diff -u <(printf '%s\n' --state "$state/cdn" --machine abc123 --listen 127.0.0.1:18443 --http3) "$state/edge-cdn.args"
diff -u <(printf '%s\n' --state "$state/proxy" --allow-target 127.0.0.1:18082) "$state/edge-proxy.args"
[[ -f $state/edge-node.stopped && -f $state/edge-cdn.stopped ]]

# A failed listener check must stop before worker startup and retain the token.
rm "$state/state.json"
export EDGE_CA=test EDGE_ENDPOINTS=one.example:7443 EDGE_CDN_ARGS=$'--http3\n--listen=127.0.0.1:19000'
printf 'fixture' > "$state/enrollment.token"
if timeout 10 bash "$root/start"; then exit 1; else [[ $? == 31 ]]; fi
diff -u <(printf '%s\n' enroll --endpoints "$EDGE_ENDPOINTS" --ca "$state/machine-ca.pem" --token-file "$state/enrollment.token" --state "$state" --http3 --cdn-listen 127.0.0.1:19000) "$state/edge-node.args"
[[ -s $state/enrollment.token ]]

# Default CDN listen restores 0.0.0.0:443 and duplicate --listen / --http3 fail preflight.
export EDGE_CDN_ARGS=''
if timeout 10 bash "$root/start"; then exit 1; else [[ $? == 31 ]]; fi
diff -u <(printf '%s\n' enroll --endpoints "$EDGE_ENDPOINTS" --ca "$state/machine-ca.pem" --token-file "$state/enrollment.token" --state "$state" --cdn-listen 0.0.0.0:443) "$state/edge-node.args"

for bad in '--listen 127.0.0.1:19000 --listen=127.0.0.1:19001' '--http3 --http3'; do
    export EDGE_CDN_ARGS="$bad"
    if timeout 10 bash "$root/start"; then exit 1; fi
done
