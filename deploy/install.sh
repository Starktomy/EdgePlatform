#!/usr/bin/env bash
# Install one verified EdgePlatform component from a local release archive.
set -euo pipefail
umask 022

usage() {
    echo 'usage: install.sh api|node ARCHIVE VERSION [PREFIX]' >&2
    exit 2
}
[[ $# == 3 || $# == 4 ]] || usage
component=$1
archive=$2
version=$3
prefix=${4:-/opt/edge-$component}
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
[[ ! -e $prefix/current && ! -L $prefix/current ]] || { echo 'use upgrade.sh for an installed release' >&2; exit 2; }
stage=$(mktemp -d "$prefix/releases/.install.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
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
unit="$prefix/.$service.service-$version"
sed "s|/opt/$service/current|$prefix/current|g" "$release/$service.service" >"$unit"
install -m 0644 "$unit" "/etc/systemd/system/$service.service"
rm -f "$unit"
systemctl daemon-reload
systemctl enable --now "$service.service"
echo "installed $component $version at $release"
