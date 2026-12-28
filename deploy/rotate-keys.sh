#!/usr/bin/env bash
# Stage a cluster secret rotation without changing the active key in place.
set -euo pipefail
umask 077

[[ $# == 2 ]] || { echo 'usage: rotate-keys.sh CLUSTER_DIRECTORY web|control' >&2; exit 2; }
cluster=$1
purpose=$2
[[ $purpose == web || $purpose == control ]] || { echo 'only web or control secrets can be staged' >&2; exit 2; }
[[ -d $cluster && ! -L $cluster ]] || { echo 'cluster directory must be a real directory' >&2; exit 2; }
current="$cluster/$purpose.key"
[[ -f $current && ! -L $current ]] || { echo 'active key is missing or is a symlink' >&2; exit 2; }
next="$cluster/$purpose.key.next"
[[ ! -e $next ]] || { echo 'a staged key already exists' >&2; exit 2; }
tmp=$(mktemp "$cluster/.$purpose.key.XXXXXX")
trap 'rm -f "$tmp"' EXIT
openssl rand -base64 48 | tr '+/' '-_' | tr -d '\n' > "$tmp"
chmod 0400 "$tmp"
mv -T "$tmp" "$next"
printf 'staged=%s\n' "$next"
printf 'commit only after every EdgeAPI replica is drained, then atomically replace %s on every replica.\n' "$current"
printf 'run the coordinated maintenance check before restarting any replica.\n'
