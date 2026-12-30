#!/usr/bin/env bash
set -euo pipefail
test "$(id -u)" = 0
if [[ $# == 0 ]]; then
  cd "$(dirname "$0")/.."
  dir=$(mktemp -d)
  trap 'rm -r --one-file-system -- "$dir"' EXIT
  "${XDP_CLANG:-clang}" -Wall -Werror -O2 -g -target bpfel ${CPPFLAGS:-} -I/usr/include/$(cc -dumpmachine) -c apps/node/bpf/edge_filter.bpf.c -o "$dir/edge_filter.bpf.o"
  go test -c -o "$dir/security.test" ./apps/node/internal/security
elif [[ $# == 2 && $1 == --prebuilt ]]; then
  dir=$(realpath -e -- "$2")
  [[ $(stat -c %u:%a "$dir") == 0:700 ]]
  for file in "$dir/security.test" "$dir/edge_filter.bpf.o"; do
    [[ -f $file && ! -L $file && $(stat -c %u "$file") == 0 && -z $(find "$file" -perm /022) ]]
  done
else
  echo "usage: $0 [--prebuilt PRIVATE_DIR]" >&2
  exit 2
fi
export EDGE_GUARD_OBJECT="$dir/edge_filter.bpf.o"
unshare --net --mount --propagation private bash -eu -c '
  mount -t bpf bpf /sys/fs/bpf
  ip link add edge-test type veth peer name edge-peer
  unshare --net -- sleep infinity &
  peer=$!
  trap "kill $peer 2>/dev/null || true; wait $peer || true" EXIT
  export EDGE_SECURITY_PEER_NS="/proc/$peer/ns/net"
  for i in {1..200}; do
    [[ $(readlink "$EDGE_SECURITY_PEER_NS") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .01
  done
  [[ $(readlink "$EDGE_SECURITY_PEER_NS") != "$(readlink /proc/self/ns/net)" ]]
  ip link set edge-peer netns "$peer"
  nsenter --net="$EDGE_SECURITY_PEER_NS" ip link set edge-peer up
  for host in 4 5; do
    nsenter --net="$EDGE_SECURITY_PEER_NS" ip addr add "192.0.2.$host/24" dev edge-peer
    nsenter --net="$EDGE_SECURITY_PEER_NS" ip -6 addr add "2001:db8::$host/64" dev edge-peer nodad
  done
  for family in -4 -6; do
    [[ -z $(nsenter --net="$EDGE_SECURITY_PEER_NS" ip "$family" route show default) ]]
  done
  ip link add edge-swap type dummy
  ip link set edge-swap up
  ip link set edge-test up
  ip addr add 192.0.2.1/24 dev edge-test
  ip -6 addr add 2001:db8::1/64 dev edge-test nodad
  [[ -z $(ip route show default) && -z $(ip -6 route show default) ]]
  nft add table inet fixture
  EDGE_GUARD_NETNS=1 "$1" -test.v
  EDGE_GUARD_RESTRICTED=1 setpriv --no-new-privs --bounding-set=-all,+net_admin,+bpf,+perfmon \
    "$1" -test.v -test.run "^TestRestrictedXDP$"
' _ "$dir/security.test"
