#!/usr/bin/env bash
# Exercise a new node with a real init, private loopback and disposable state.
set -euo pipefail
arch=$(go env GOARCH)
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
archive="$PWD/dist/edge-node-alpine-$arch.tar.gz"
test -f "$archive"
work=$(mktemp -d)
logger=''
guest=''
runtime=''
cleanup() {
    local id
    for id in "$logger" "$guest"; do
        if [[ -n "$id" ]]; then
            docker stop --timeout 3 "$id" >/dev/null || true
            docker rm "$id" >/dev/null || true
        fi
    done
    if [[ -n "$runtime" ]]; then docker volume rm "$runtime" >/dev/null || true; fi
    rm -r -- "$work"
}
trap cleanup EXIT
CGO_ENABLED=0 go test -c -ldflags '-s -w' -o "$work/agent.test" ./apps/node/internal/agent
docker build --provenance=false -t "edge-openrc-test:$arch" - <<'DOCKER'
FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache openrc bash ca-certificates coreutils curl diffutils findutils flock \
    openssl python3 runuser setpriv shadow tar util-linux-misc bird2 iproute2 libgcc nftables rsyslog
DOCKER

# Share the guest PID namespace for imuxsock's trusted process metadata and
# a private /run for the two sockets. Only the node needs mount and BPF access.
cat > "$work/rsyslog.conf" <<'CONF'
global(net.enableDNS="off" localHostName="localhost" abortOnUncleanConfig="on")
module(load="imuxsock" SysSock.Name="/run/test-dev-log" SysSock.Annotate="on" SysSock.ParseTrusted="on")
template(name="TestOrigin" type="string" string="%inputname%|%$!uid%|%$!pid%|%$!appname%|%msg%\n")
action(type="omfile" file="/run/edge-test.log" template="TestOrigin")
CONF
tar -xOf "$archive" "edge-node-alpine-$arch/edge-security.rsyslog.conf" >> "$work/rsyslog.conf"
runtime=$(docker volume create)
guest=$(docker run --detach --init --network none --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    --cap-add BPF --cap-add PERFMON \
    --security-opt apparmor=unconfined --env EDGE_OPENRC_SMOKE=1 \
    -v "$runtime:/run" \
    -v "$archive:/root/${archive##*/}:ro" \
    -v "$PWD/tests/openrc_smoke.py:/root/openrc_smoke.py:ro" \
    -v "$work/agent.test:/root/agent.test:ro" \
    "edge-openrc-test:$arch" /root/agent.test -test.run '^TestAlpineOpenRC$' -test.v -test.timeout 5m)

# Keep rsyslog under Docker's default security profile, independent of both
# the mount fixture and any host policy for the distribution's rsyslogd.
logger=$(docker run --detach --network none --pid="container:$guest" --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    -v "$runtime:/run" -v "$work/rsyslog.conf:/etc/rsyslog.conf:ro" \
    "edge-openrc-test:$arch" sh -ec 'rsyslogd -N1 && exec rsyslogd -n -i /run/test-rsyslog.pid')
result=$(docker wait "$guest")
docker logs "$guest"
docker logs "$logger"
test "$result" = 0
