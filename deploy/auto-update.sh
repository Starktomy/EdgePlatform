#!/usr/bin/env bash
# Fetch only a release authorized for this host's component, CPU and channel.
set -euo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[[ $# == 1 && ( $1 == api || $1 == node ) ]] || die 'usage: auto-update.sh api|node'
component=$1
prefix=${EDGE_SYSTEM_ROOT:-}/opt/edge-$component
key=${EDGE_SYSTEM_ROOT:-}/etc/edge-$component/update.pub
base=${EDGE_UPDATE_URL:?missing update URL}
channel=${EDGE_UPDATE_CHANNEL:?missing channel}
floor=${EDGE_UPDATE_MIN_SERIAL:?missing minimum release serial}
[[ -f $key && ! -L $key ]] || die 'missing pinned update public key'
[[ $base =~ ^https://[a-zA-Z0-9_.:-]+(/[a-zA-Z0-9._-]+)*$ && $channel =~ ^[a-zA-Z0-9_-]{1,48}$ ]] || die 'invalid update origin or channel'
[[ $floor =~ ^[1-9][0-9]{0,16}$ ]] || die 'invalid minimum serial'
if [[ $component == api && ${EDGE_READY_URL:-} != https://* ]]; then die 'a direct API readiness URL is required'; fi
if [[ -n ${EDGE_READY_URL:-} && ! ${EDGE_READY_URL} =~ ^https?:// ]]; then die 'invalid readiness URL'; fi
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die 'unsupported update architecture' ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
fetch() {
    local code
    code=$(curl -q --proto '=https' --fail --silent --show-error --connect-timeout 10 --max-time 180 \
        --max-filesize "$2" --write-out '%{http_code}' --output "$tmp/$1" -- "$base/$channel/$1") || return 1
    [[ $code == 200 ]]
}
target=linux scope=$component
if [[ $component == node && -f ${EDGE_SYSTEM_ROOT:-}/etc/alpine-release ]]; then
    target=alpine scope=node-alpine
fi
manifest="edge-$component-$target-$arch.release"
fetch "$manifest" 512
fetch "$manifest.sig" 1024
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$tmp/$manifest" -sigfile "$tmp/$manifest.sig" >/dev/null || die 'release signature rejected'
read -r format audience cpu track serial expires digest extra < "$tmp/$manifest"
[[ $format == edge-v1 && $audience == "$scope" && $cpu == "$arch" && $track == "$channel" && -z $extra ]] || die 'wrong release scope'
[[ $serial =~ ^[1-9][0-9]{0,16}$ && $expires =~ ^[1-9][0-9]{9,11}$ && $digest =~ ^[a-f0-9]{64}$ ]] || die 'invalid release metadata'
printf '%s\n' "edge-v1 $scope $arch $channel $serial $expires $digest" | cmp -s - "$tmp/$manifest" || die 'noncanonical release metadata'
(( serial >= floor && expires > $(date +%s) )) || die 'release is too old or expired'
if [[ -f $prefix/.update-serial ]]; then
    last=$(<"$prefix/.update-serial")
    [[ $last =~ ^[1-9][0-9]{0,16}$ ]] || die 'cannot read update serial'
    if (( serial <= last )); then exit 0; fi
fi
fetch "$digest.tar.gz" 268435456
EDGE_RELEASE_SHA256=$digest EDGE_UPDATE_SERIAL=$serial EDGE_UPDATE_EXPIRES=$expires \
    "$prefix/current/upgrade.sh" "$component" "$tmp/$digest.tar.gz" "auto-$serial" "$prefix" "${EDGE_READY_URL:-}"
