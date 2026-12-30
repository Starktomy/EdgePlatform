#!/usr/bin/env bash
# Exercise a new node with a real init, private loopback and disposable state.
set -euo pipefail
arch=$(go env GOARCH)
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
archive="$PWD/dist/edge-node-alpine-$arch.tar.gz"
test -f "$archive"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go test -c -ldflags '-s -w' -o "$work/agent.test" ./apps/node/internal/agent
docker build --provenance=false -t "edge-openrc-test:$arch" - <<'DOCKER'
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openrc bash ca-certificates coreutils curl diffutils findutils flock \
    openssl python3 runuser setpriv shadow tar bird2 iproute2 libgcc nftables rsyslog
DOCKER

# The launcher creates private bind mounts and the test inspects the worker
# mount views through /proc. Do not give the container a network or host state.
docker run --rm --init --network none --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    --cap-add BPF --cap-add PERFMON \
    --security-opt apparmor=unconfined --env EDGE_OPENRC_SMOKE=1 \
    -v "$archive:/root/${archive##*/}:ro" \
    -v "$PWD/tests/openrc_smoke.py:/root/openrc_smoke.py:ro" \
    -v "$work/agent.test:/root/agent.test:ro" \
    "edge-openrc-test:$arch" /root/agent.test -test.run '^TestAlpineOpenRC$' -test.v -test.timeout 5m
