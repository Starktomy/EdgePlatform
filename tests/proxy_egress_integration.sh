#!/usr/bin/env bash
# All globally scoped test IPs live inside two private network namespaces.
# Compile outside the namespaces so the Go toolchain can use its module cache.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -f "$work"/{worker.test,ready}; rmdir "$work"' EXIT
go test -c -tags=with_utls,badlinkname -ldflags=-checklinkname=0 -o "$work/worker.test" ./apps/proxy/internal/worker
unshare --net -- bash -es "$work" <<'INNER'
set -euo pipefail
work=$1
ip link set lo up
ip link add edge-source type veth peer name edge-origin
unshare --net -- python3 -u - "$work/ready" <<'PY' &
import pathlib, select, socket, subprocess, sys, time
for _ in range(500):
    if pathlib.Path('/sys/class/net/edge-origin').exists() and 'edge-origin' in dict(socket.if_nameindex()).values():
        break
    time.sleep(.01)
subprocess.run(['ip', 'link', 'set', 'edge-origin', 'up'],check=True)
listeners=[]
for family, ip, prefix in [(socket.AF_INET, '93.184.216.2', 24), (socket.AF_INET6, '2606:2800:220:1::2',64)]:
    subprocess.run(['ip','addr','add',ip+'/'+str(prefix),'dev','edge-origin']+(['nodad'] if prefix==64 else []),check=True)
    for mode in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        sock=socket.socket(family,mode)
        sock.bind((ip,19021))
        if mode==socket.SOCK_STREAM:
            sock.listen()
        listeners.append(sock)
pathlib.Path(sys.argv[1]).touch()
while True:
    for server in select.select(listeners,[],[])[0]:
        if server.type==socket.SOCK_STREAM:
            channel,addr=server.accept()
            with channel:
                channel.settimeout(4)
                if channel.recv(32):
                    channel.sendall(addr[0].encode())
        else:
            data,addr=server.recvfrom(4096)
            server.sendto(addr[0].encode()+b'/'+data,addr)
PY
origin=$!
trap 'kill "$origin" 2>/dev/null || true; wait "$origin" 2>/dev/null || true' EXIT
for i in {1..300}; do
    [[ $(readlink "/proc/$origin/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .01
done
kill -0 "$origin"
ip link set edge-origin netns "$origin"
ip link set edge-source up
# Put another source first to catch an accidental default-route fallback.
for n in 1 3; do
    ip addr add "93.184.216.$n/24" dev edge-source
    ip -6 addr add "2606:2800:220:1::$n/64" nodad dev edge-source
done
for i in {1..500}; do
    [[ -f "$work/ready" ]] && break
    kill -0 "$origin"
    sleep .01
done
[[ -f "$work/ready" && -z $(ip route show default) && -z $(ip -6 route show default) ]]
EDGE_PROXY_EGRESS_NETNS=1 "$work/worker.test" -test.timeout=40s -test.v -test.run '^TestIsolatedDualStackProxySources$'
INNER
