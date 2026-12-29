#!/usr/bin/env bash
# Exercise the packaged mount directives in transient units with disposable
# paths. No EdgePlatform installation, network capabilities or keys required.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d /var/lib/edge-worker-test.XXXXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
name=${root##*/}
mkdir -m 0700 "$root"/{proxy,cdn,bird,router,config,runtime}
touch "$root"/{state.json,config/local.conf,runtime/bird.ctl,bird/edge.conf}
chown -R nobody "$root"
for role in cdn proxy router bird; do
    properties=()
    while IFS= read -r setting; do
        case "$setting" in
            StateDirectory=*|StateDirectoryMode=*|TemporaryFileSystem=*|BindPaths=*|BindReadOnlyPaths=*|InaccessiblePaths=*|ProtectSystem=*|NoNewPrivileges=*)
                setting=${setting//\/etc\/edge-node/$root\/config}
                setting=${setting//\/run\/edge-bird/$root\/runtime}
                setting=${setting//edge-node/$name}
                properties+=(-p "$setting") ;;
        esac
    done < "deploy/edge-$role.service"
    systemd-run --quiet --wait --collect --pipe -p User=nobody "${properties[@]}" -- /bin/bash -euc '
        root=$1 role=$2
        [[ ! -w $root && ! -e $root/state.json ]]
        for peer in cdn proxy router bird; do
            if [[ $role == router && $peer == bird ]]; then
                [[ -w $root/bird/edge.conf ]]
            elif [[ $role != "$peer" ]]; then
                [[ ! -e $root/$peer ]]
            fi
        done
        case "$role" in
            bird) [[ -r $root/bird/edge.conf && ! -w $root/bird/edge.conf ]] ;;
            *) touch "$root/$role/worker-test" ;;
        esac
    ' bash "$root" "$role"
    if [[ $role != bird ]]; then test -f "$root/$role/worker-test"; fi
    echo "OK  $role worker state visibility and write permissions"
done
