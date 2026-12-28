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

case $component in
    api) service=edge-api; artifact=edge-api-linux-$(uname -m) ;;
    node) service=edge-node; artifact=edge-node-linux-$(uname -m) ;;
esac
case $(uname -m) in
    x86_64) artifact=${artifact//x86_64/amd64} ;;
    aarch64) artifact=${artifact//aarch64/arm64} ;;
    *) echo 'unsupported Linux architecture' >&2; exit 2 ;;
esac

release="$prefix/releases/$version"
install -d -m 0755 "$prefix/releases"
[[ ! -e $release ]] || { echo 'release directory already exists' >&2; exit 2; }
stage=$(mktemp -d "$prefix/releases/.install.XXXXXX")
trap 'rm -rf "$stage"' EXIT
tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$stage"
[[ -x $stage/$service && -f $stage/SHA256SUMS ]] || { echo 'invalid release inventory' >&2; exit 2; }
(cd "$stage" && sha256sum -c SHA256SUMS)
install -d -m 0755 "$release"
cp -a "$stage/." "$release/"
chown -R root:root "$release"
chmod 0755 "$release/$service"
ln -s "$release" "$prefix/.next-$version"
mv -Tf "$prefix/.next-$version" "$prefix/current"
if [[ $component == api ]]; then
    install -m 0644 "$release/edge-api.service" /etc/systemd/system/edge-api.service
else
    install -m 0644 "$release/edge-node.service" /etc/systemd/system/edge-node.service
fi
systemctl daemon-reload
systemctl enable --now "edge-$component.service"
echo "installed $component $version at $release"
