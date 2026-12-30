#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
test "$(id -u)" = 0
dir=$(mktemp -d)
trap 'rm -r --one-file-system -- "$dir"' EXIT
export EDGE_GUARD_OBJECT="$dir/filter.o"
"${XDP_CLANG:-clang}" -Wall -Werror -O2 -g -target bpfel ${CPPFLAGS:-} -I/usr/include/$(cc -dumpmachine) -c apps/node/bpf/edge_filter.bpf.c -o "$EDGE_GUARD_OBJECT"
go test -c -o "$dir/test" ./apps/node/internal/security
unshare --net --mount --propagation private bash -eu -c '
  mount -t bpf bpf /sys/fs/bpf
  ip link add edge-test type veth peer name edge-peer
  ip link set edge-test up
  ip addr add 192.0.2.1/24 dev edge-test
  ip -6 addr add 2001:db8::1/64 dev edge-test nodad
  [[ -z $(ip route show default) && -z $(ip -6 route show default) ]]
  nft add table inet fixture
  EDGE_GUARD_NETNS=1 "$1" -test.v
' _ "$dir/test"
