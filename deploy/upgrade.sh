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
[[ $prefix =~ ^/[a-zA-Z0-9_./-]+$ && $prefix != */ && $prefix != *"/../"* && $prefix != */.. ]] || usage
service="edge-$component"
release="$prefix/releases/$version"
if [[ ! -d $prefix/releases ]]; then
    install -d -m 0755 "$prefix/releases"
fi
exec 9>"$prefix/.release.lock"
flock -n 9 || { echo 'another release operation is running' >&2; exit 2; }
[[ ! -e $release && ! -L $release ]] || { echo 'release directory already exists' >&2; exit 2; }
[[ -L $prefix/current && -x $prefix/current/$service ]] || { echo 'no installed release to restore' >&2; exit 2; }
previous=$(readlink -f "$prefix/current")
if [[ -n $ready ]]; then
    command -v curl >/dev/null || { echo 'curl is required for readiness verification' >&2; exit 2; }
fi
stage=$(mktemp -d "$prefix/releases/.upgrade.XXXXXX")
rollback=0
cleanup() {
    rm -rf -- "$stage"
    if [[ $rollback == 1 ]]; then
        ln -s "$previous" "$prefix/.rollback-$version"
        mv -Tf "$prefix/.rollback-$version" "$prefix/current"
        systemctl daemon-reload
        systemctl restart "$service.service" || echo 'previous service failed to restart' >&2
    fi
}
trap cleanup EXIT
tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$stage"
[[ -x $stage/$service && -f $stage/$service.service && -f $stage/SHA256SUMS ]] || { echo 'invalid release inventory' >&2; exit 2; }
[[ -z $(find "$stage" ! -type d ! -type f -print -quit) ]] || { echo 'unexpected release entry' >&2; exit 2; }
(cd "$stage" && sha256sum --strict -c SHA256SUMS)
chown -R root:root "$stage"
# mktemp creates the root as 0700. The service runs as a separate user.
chmod 0755 "$stage" "$stage/$service"
mv -T "$stage" "$release"
ln -s "$release" "$prefix/.next-$version"
mv -Tf "$prefix/.next-$version" "$prefix/current"
rollback=1
systemctl daemon-reload
systemctl restart "$service.service"
if [[ -n $ready ]]; then
    # Allow listeners and asynchronous key observation to converge. Only
    # the exact readiness response counts, never a redirect to another host.
    for attempt in {1..10}; do
        if code=$(curl --silent --max-time 2 --output /dev/null --write-out '%{http_code}' -- "$ready") && [[ $code == 200 ]]; then
            break
        fi
        if [[ $attempt == 10 ]]; then
            echo 'release readiness check failed' >&2
            exit 1
        fi
        sleep 1
    done
fi
systemctl is-active --quiet "$service.service"
rollback=0
echo "upgraded $component to $version"
