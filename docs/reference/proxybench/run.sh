#!/usr/bin/env bash
set -euo pipefail
P=$(cd "$(dirname "$0")" && pwd)
test "$(git rev-parse HEAD)" = 0a29338e1f102a462363ce3527417029f89bab28
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/{singbox,xray,load,main.go,overlay.json}; rmdir "$tmp"' EXIT
export GOWORK=off
for engine in singbox xray load; do
    sourcefile=server
    if test "$engine" = load; then sourcefile=load; fi
    sed "s/ENGINE/$engine/g" "$P/$sourcefile.go.in" > "$tmp/main.go"
    python3 - "$tmp" <<'PY'
from pathlib import Path
import json,sys
d=Path(sys.argv[1])
(d/'overlay.json').write_text(json.dumps({'Replace':{str(Path('cmd/local_bench/main.go').resolve()):str(d/'main.go')}}))
PY
    go build -mod=readonly -p 3 -overlay="$tmp/overlay.json" -o "$tmp/$engine" ./cmd/local_bench
done
unshare --net -- sh -ec 'ip link set lo up; ip addr add 192.0.2.123/32 dev lo; exec python3 "$1/run.py" "$2"' -- "$P" "$tmp"
