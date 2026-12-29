#!/usr/bin/env bash
# Fetch only immutable, public test inputs. Never start a listener.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-report}
case "$mode" in report|check) ;; *) exit 2 ;; esac
case "${2:-lts}" in
    lts) rev=4e35c7cbd92487a2c98d5dda0ed8178965f24775 ;;
    4.32.0) rev=8721d76b6a308862871bf9ce7f00f4886a49da10 ;;
    upstream) rev=30cb436b261a9f5ec32a5a0677e17f3cfa1a8739 ;;
    *) exit 2 ;;
esac
engine=f240a18a20decdf01174439dbaddce8f7a0201a7
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
git -C "$workspace" init --quiet
git -C "$workspace" fetch --quiet --depth 1 https://github.com/coreruleset/coreruleset.git "$rev"
git -C "$workspace" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$workspace" rev-parse HEAD)" = "$rev"
# Obtain the codepage table from the same commit as the locked dependency.
mkdir "$workspace/map"
git -C "$workspace/map" init --quiet
git -C "$workspace/map" fetch --quiet --depth 1 https://github.com/zentinelproxy/zentinel-modsec.git "$engine"
git -C "$workspace/map" show "$engine:tests/data/unicode.mapping" > "$workspace/map/unicode.mapping"
echo "5e4500ef82e45c49d8edd9513648939710d6c8cc2d5997513b32866dc5d9be23  $workspace/map/unicode.mapping" | sha256sum --check --status
echo "CRS $rev, zentinel-modsec $engine" >&2
cargo run --release --locked -- "$mode" "$workspace" "$workspace/map/unicode.mapping"
