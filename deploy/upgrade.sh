#!/usr/bin/env bash
# Atomically upgrade a component and roll back if its readiness probe fails.
set -euo pipefail
umask 022

usage() {
    echo 'usage: upgrade.sh api|node ARCHIVE VERSION [PREFIX] [READY_URL]' >&2
    exit 2
}
[[ $# == 3 || $# == 4 || $# == 5 ]] || usage
component=$1
archive=$2
version=$3
prefix=${4:-/opt/edge-$component}
ready=${5:-}
[[ $component == api || $component == node ]] || usage
[[ $version =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$ ]] || { echo 'invalid release version' >&2; exit 2; }
[[ -f $archive && ! -L $archive ]] || { echo 'release archive must be a regular file' >&2; exit 2; }
case $component in api) service=edge-api; binary=edge-api ;; node) service=edge-node; binary=edge-node ;; esac

release="$prefix/releases/$version"
install -d -m 0755 "$prefix/releases"
[[ ! -e $release ]] || { echo 'release directory already exists' >&2; exit 2; }
stage=$(mktemp -d "$prefix/releases/.upgrade.XXXXXX")
previous=$(readlink -f "$prefix/current" 2>/dev/null || true)
rollback=1
cleanup() {
    rm -rf "$stage"
    if [[ $rollback == 1 && -n $previous && -d $previous ]]; then
        ln -s "$previous" "$prefix/.rollback-$version"
        mv -Tf "$prefix/.rollback-$version" "$prefix/current"
        systemctl daemon-reload
        systemctl restart "$service.service" || true
    fi
}
trap cleanup EXIT
tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$stage"
[[ -x $stage/$binary && -f $stage/SHA256SUMS ]] || { echo 'invalid release inventory' >&2; exit 2; }
(cd "$stage" && sha256sum -c SHA256SUMS)
install -d -m 0755 "$release"
cp -a "$stage/." "$release/"
chown -R root:root "$release"
chmod 0755 "$release/$binary"
ln -s "$release" "$prefix/.next-$version"
mv -Tf "$prefix/.next-$version" "$prefix/current"
systemctl daemon-reload
systemctl restart "$service.service"
if [[ -n $ready ]]; then
    command -v curl >/dev/null || { echo 'curl is required for readiness verification' >&2; exit 2; }
    curl --fail --silent --show-error --max-time 10 "$ready" >/dev/null
fi
rollback=0
echo "upgraded $component to $version"
