#!/usr/bin/env bash
# Switch a release and its selected services as one recoverable operation.
set -euo pipefail
umask 022
die() { echo "$*" >&2; exit 1; }
mode=upgrade
controller_only=0
case ${1:-} in
    --install) mode=install; shift ;;
    --controller-only) controller_only=1; shift ;;
esac
[[ $# -ge 3 && $# -le 5 ]] || die "usage: $mode.sh [--controller-only] api|node ARCHIVE VERSION [PREFIX] [READY_URL]"
component=$1 archive=$2 version=$3
[[ $component == api || $component == node ]] || die 'invalid component'
[[ $controller_only == 0 || $component == node ]] || die 'controller-only requires a node upgrade'
service=edge-$component
prefix=${4:-/opt/$service}
ready=${5:-}
[[ $version =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$ ]] || die 'invalid release version'
[[ $prefix =~ ^/[a-zA-Z0-9_./-]+$ && $prefix != */ && $prefix != *"/../"* && $prefix != */.. ]] || die 'invalid prefix'
[[ -f $archive && ! -L $archive ]] || die 'release archive must be a regular file'
if [[ -n $ready ]]; then
    [[ $ready == https://* ]] || die 'readiness URL must use HTTPS'
    command -v curl >/dev/null || die 'curl is required for readiness verification'
fi
# A private staging root lets the release tests exercise real file operations.
root=${EDGE_SYSTEM_ROOT:-}
unitdir=$root/etc/systemd/system
manager=systemd target=linux suffix=.service service_mode=0644
if [[ -f $root/etc/alpine-release ]]; then
    manager=openrc unitdir=$root/etc/init.d suffix= service_mode=0755
    if [[ $component == node ]]; then target=alpine; fi
fi
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) die 'unsupported host architecture' ;;
esac
manage() {
    local action=$1 name=${2:-}
    if [[ $manager == systemd ]]; then
        case $action in
            reload) systemctl daemon-reload ;;
            is-active|is-enabled) systemctl "$action" --quiet "$name.service" ;;
            *) systemctl "$action" "$name.service" ;;
        esac
        return
    fi
    # Do not pass the release lock to long-lived supervisors.
    case $action in
        reload) : ;;
        is-enabled) compgen -G "$root/etc/runlevels/*/$name" >/dev/null ;;
        is-active) rc-service "$name" status >/dev/null 2>&1 9>&- ;;
        enable) rc-update add "$name" default 9>&- ;;
        disable) rc-update del "$name" default 9>&- ;;
        *) rc-service "$name" "$action" 9>&- ;;
    esac
}
config=$root/etc/edge-node
state=$root/var/lib/edge-node
release=$prefix/releases/$version
[[ -d $unitdir && ! -L $unitdir ]] || die 'invalid service directory'
[[ -d $prefix/releases ]] || install -d -m 0755 "$prefix/releases"
exec 9>"$prefix/.release.lock"
flock -n 9 || die 'another release operation is running'
[[ ! -e $release && ! -L $release ]] || die 'release directory already exists'
previous=
if [[ $mode == install ]]; then
    [[ ! -e $prefix/current && ! -L $prefix/current ]] || die 'use upgrade.sh for an installed release'
else
    [[ -L $prefix/current && -x $prefix/current/$service ]] || die 'no installed release to restore'
    previous=$(readlink -f "$prefix/current")
fi

# Read only the supported module flags. Never execute a systemd environment file.
units=()
node_flags=()
new_env=0
access_only=0
select_worker() {
    local role=$1 flag=$1
    case $role in
        router) flag=routing; units+=(edge-bird) ;;
        access) flag=access; role=router; access_only=1 ;;
        cdn|proxy) [[ -s $config/$role.env ]] || die "missing $role.env" ;;
        *) die "unknown worker $role" ;;
    esac
    [[ " ${units[*]} " != *" edge-$role "* ]] || die "duplicate worker $role"
    units+=("edge-$role")
    node_flags+=("--$flag-state" "/var/lib/edge-node/$role")
}
if [[ $component == node ]]; then
    if [[ -e $config/node.env ]]; then
        [[ -z ${EDGE_NODE_MODULES:-} ]] || die 'existing node.env owns module selection'
        [[ ! -L $config/node.env && -r $config/node.env && -f $config/node.env ]] || die 'cannot read node.env'
        settings=()
        while IFS= read -r line || [[ -n $line ]]; do
            if [[ $line =~ ^[[:space:]]*EDGE_MODULES[[:space:]]*=[[:space:]]*(.*)$ ]]; then settings+=("${BASH_REMATCH[1]}"); fi
        done < "$config/node.env"
        (( ${#settings[@]} <= 1 )) || die 'duplicate EDGE_MODULES'
        if (( ${#settings[@]} )); then
            raw=${settings[0]}
            raw=${raw#\"}; raw=${raw%\"}
            raw=${raw#\'}; raw=${raw%\'}
            read -ra options <<<"$raw"
            for ((i=0; i<${#options[@]}; i+=2)); do
                case ${options[i]} in
                    --routing-state) role=router ;;
                    --access-state) role=access ;;
                    --proxy-state) role=proxy ;;
                    --cdn-state) role=cdn ;;
                    *) die 'unexpected EDGE_MODULES flag' ;;
                esac
                worker_dir=$role
                if [[ $role == access ]]; then worker_dir=router; fi
                [[ ${options[i+1]:-} == "/var/lib/edge-node/$worker_dir" ]] || die 'unexpected worker directory'
                select_worker "$role"
            done
        fi
    elif [[ -n ${EDGE_NODE_MODULES:-} ]]; then
        [[ $mode == install && ${EDGE_NODE_MODULES} =~ ^(router|access|proxy|cdn)(,(router|access|proxy|cdn))*$ ]] || die 'invalid initial worker list'
        IFS=, read -ra roles <<<"$EDGE_NODE_MODULES"
        for role in "${roles[@]}"; do select_worker "$role"; done
        new_env=1
    fi
fi
# OpenRC host protection is an explicit local opt-in. Only manage a running
# instance, so an operator's emergency stop survives an automatic upgrade.
if [[ $component == node && $manager == openrc && $mode == upgrade ]] && manage is-active edge-node-security; then
    units+=(edge-node-security)
fi
units+=("$service")
if (( ${#units[@]} > 1 )); then
    command -v ss >/dev/null || die 'install iproute2 for worker readiness checks'
fi
stage=$(mktemp -d "$prefix/releases/.stage.XXXXXX")
rollback=0
touched=()
activate=()
new_templates=()
declare -A active enabled
switch_release() {
    ln -sfn "$1" "$stage/link"
    mv -Tf "$stage/link" "$prefix/current"
}
cleanup() {
    local result=$? u
    trap - EXIT
    set +e
    if (( rollback )); then
        echo "restoring previous $component release and units" >&2
        for u in "${touched[@]}"; do
            if [[ ${active[$u]} == no ]]; then manage stop "$u"; fi
            if [[ $mode == install && ${enabled[$u]} == no ]]; then manage disable "$u"; fi
        done
        if [[ -n $previous ]]; then switch_release "$previous"; else rm -f "$prefix/current"; fi
        for u in "${activate[@]}"; do
            if [[ -e $stage/saved/$u$suffix ]]; then
                cp -p "$stage/saved/$u$suffix" "$unitdir/$u$suffix"
            else
                rm -f "$unitdir/$u$suffix"
            fi
        done
        for u in "${new_templates[@]}"; do rm -f "$unitdir/$u"; done
        if (( new_env )); then rm -f "$config/node.env"; fi
        manage reload
        for u in "${touched[@]}"; do
            if [[ ${active[$u]} == yes && $u != edge-bird ]]; then
                manage restart "$u" || echo "failed to restore $u" >&2
            fi
        done
        if [[ $(readlink -f "$prefix/current") != "$release" ]]; then rm -rf -- "$release"; fi
    fi
    rm -rf -- "$stage"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
mkdir "$stage/saved" "$stage/unpacked"
# Check the exact copy we will extract, even if the source is replaced.
cp -- "$archive" "$stage/package"
if [[ -n ${EDGE_RELEASE_SHA256:-} ]]; then
    [[ $EDGE_RELEASE_SHA256 =~ ^[0-9a-f]{64}$ ]] || die 'invalid release digest'
    [[ $(sha256sum <"$stage/package") == "$EDGE_RELEASE_SHA256  -" ]] || die 'release digest mismatch'
fi
tar -tzf "$stage/package" | awk -F/ -v expected="$service-$target-$arch" \
    '$1!=expected || /(^|\/)\.\.(\/|$)/ { exit 1 }' || die 'wrong release target or unsafe archive path'
tar -tvzf "$stage/package" | awk 'substr($0,1,1) !~ /^[-d]$/ { exit 1 }' || die 'unexpected archive entry'
tar --no-same-owner --no-same-permissions -xzf "$stage/package" --strip-components=1 -C "$stage/unpacked"
(
    cd "$stage/unpacked"
    [[ -f SHA256SUMS && -s SHA256SUMS ]] || die 'missing release inventory'
    LC_ALL=C awk '!/^[0-9a-f]+  [a-zA-Z0-9_@.\/-]+$/ || length($1)!=64 || $2 ~ /(^\/|(^|\/)\.\.?($|\/))/ {exit 1}' SHA256SUMS || die 'invalid release inventory'
    diff -u <(cut -c67- SHA256SUMS | LC_ALL=C sort) <(find . -type f ! -path ./SHA256SUMS -printf '%P\n' | LC_ALL=C sort)
    sha256sum --strict --quiet -c SHA256SUMS
)
chown -R root:root "$stage/unpacked"
chmod -R go-w "$stage/unpacked"
chmod 0755 "$stage/unpacked"

worker_unchanged() {
    local name=$1 binary=$2
    [[ ${active[$name]} == yes ]] || return 1
    cmp -s "$stage/$name.unit" "$unitdir/$name$suffix" || return 1
    if [[ $manager == openrc ]]; then
        manage ready "$name" || return 1
        local dependency=openrc-launch.py
        if [[ $component == node ]]; then dependency=edge-node; fi
        if [[ $name == edge-node-security ]]; then dependency=edge_filter.bpf.o; fi
        cmp -s "$previous/$dependency" "$stage/unpacked/$dependency" || return 1
    fi
    [[ $name == edge-bird ]] || cmp -s "$stage/unpacked/$binary" "$previous/$binary"
}

for u in "${units[@]}"; do
    binary=$u
    if [[ $u == edge-node-security ]]; then
        binary=edge-node
        [[ -s $stage/unpacked/edge_filter.bpf.o && -f $stage/unpacked/edge-node-security.openrc ]] ||
            die 'release lacks active OpenRC host protection'
    fi
    [[ $u == edge-bird || -x $stage/unpacked/$binary ]] || die "missing $binary executable"
    [[ ! -L $unitdir/$u$suffix ]] || die "refusing to replace a symlink for $u"
    if [[ -e $unitdir/$u$suffix ]]; then cp -p "$unitdir/$u$suffix" "$stage/saved/"; fi
    active[$u]=no enabled[$u]=no
    if [[ $manager == openrc ]]; then
        [[ -f $stage/unpacked/edge.openrc ]] || die 'missing OpenRC support'
        [[ $component == node || -x $stage/unpacked/openrc-launch.py ]] || die 'missing OpenRC launcher'
        if [[ $mode == install && ( -e $unitdir/$u || -e $root/etc/conf.d/$u || -L $root/etc/conf.d/$u ) ]]; then
            die "existing OpenRC service configuration for $u"
        fi
        if [[ $u == edge-node-security ]]; then
            sed "s|/opt/edge-node/current|$prefix/current|g" "$previous/edge-node-security.openrc" > "$stage/$u.prev"
            cmp -s "$stage/$u.prev" "$unitdir/$u" || die 'locally modified host protection service'
            sed "s|/opt/edge-node/current|$prefix/current|g" "$stage/unpacked/edge-node-security.openrc" > "$stage/$u.unit"
        elif [[ $component == api ]]; then
            sed "s|command=\"/usr/bin/unshare\"|command=\"$prefix/current/openrc-launch.py\"|g; s|-m -i --propagation private @CURRENT@/edge-node launch @UNIT@|@UNIT@|g; s|@CURRENT@|$prefix/current|g; s|@UNIT@|$u|g" "$stage/unpacked/edge.openrc" > "$stage/$u.unit"
        else
            sed "s|@CURRENT@|$prefix/current|g; s|@UNIT@|$u|g" "$stage/unpacked/edge.openrc" > "$stage/$u.unit"
        fi
    else
        [[ -f $stage/unpacked/$u.service ]] || die "missing $u unit"
        sed "s|/opt/$service/current|$prefix/current|g" "$stage/unpacked/$u.service" > "$stage/$u.unit"
    fi
    if [[ $access_only == 1 && $u == edge-router ]]; then
        # Same socket and executable. Keep this role independent of BIRD and
        # do not let optional router.env arguments override its restriction.
        if [[ $manager == openrc ]]; then
            sed -i -e '/edge-router) after edge-bird/d' -e 's|/edge-node launch edge-router"|/edge-node launch edge-access"|' "$stage/$u.unit"
            grep -q '/edge-node launch edge-access"' "$stage/$u.unit" || die 'missing OpenRC access-mode launcher'
        else
            sed -i -e '/^Wants=edge-bird.service$/d' -e 's/ edge-bird.service$//' \
                -e 's, /var/lib/edge-node/bird$,,' -e 's, edge-node/bird$,,' \
                -e '/^EnvironmentFile=/d' -e '/^ExecStart=/s/ --bird-config .*/ --host-only/' "$stage/$u.unit"
            grep -q '^ExecStart=.* --host-only$' "$stage/$u.unit" || die 'missing restricted worker command'
            if grep -q 'edge-bird\|/edge-node/bird' "$stage/$u.unit"; then die 'unexpected BIRD dependency'; fi
        fi
    fi
    if manage is-active "$u"; then active[$u]=yes; fi
    if manage is-enabled "$u"; then enabled[$u]=yes; fi
    # Keep healthy workers running on both the forward and rollback paths.
    # current is shared, so even a later service restart must see the same
    # worker payload when the operator requests a controller-only upgrade.
    if [[ $mode == upgrade && $u != "$service" ]]; then
        if worker_unchanged "$u" "$binary"; then
            continue
        fi
        (( controller_only == 0 )) || die "$u is inactive or changed, schedule a full node upgrade"
    fi
    activate+=("$u")
done
if [[ $mode == upgrade && $component == node ]]; then
    for u in edge-bird edge-router edge-proxy edge-cdn; do
        if [[ ! -v active[$u] ]] && { manage is-active "$u" || manage is-enabled "$u"; }; then
            die "node.env omits configured worker $u"
        fi
    done
fi
if [[ -v active[edge-bird] ]]; then
    [[ -x $root/usr/sbin/bird ]] || die 'install BIRD 2 first'
    if [[ $manager == openrc ]]; then
        [[ $("$root/usr/sbin/bird" --version 2>&1) == "BIRD version 2."* ]] || die 'install the Alpine bird2 package'
        if manage is-active bird || manage is-enabled bird; then die 'conflicting distribution bird service'; fi
    fi
    if [[ ! -s $state/bird/edge.conf ]]; then
        id=${EDGE_ROUTER_ID:-}
        [[ $mode == install && $id =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || die 'provide EDGE_ROUTER_ID on first install'
        IFS=. read -ra octets <<<"$id"
        for octet in "${octets[@]}"; do (( 10#$octet <= 255 )) || die 'invalid router ID'; done
        # The state tree belongs to the node. Write there only as its UID.
        runuser -u edge-node -- bash -euc '
            umask 077
            mkdir -p "$1/bird"
            set -C
            printf "router id %s;\nprotocol device {}\n" "$2" > "$1/bird/edge.conf"
        ' bash "$state" "$id" 9>&-
    fi
    runuser -u edge-node -- "$root/usr/sbin/bird" -p -c "$state/bird/edge.conf" 9>&-
fi

# Recheck under the same lock used by manual upgrades. Remember attempts
# before restarting anything so a bad release cannot repeatedly flap units.
if [[ -n ${EDGE_UPDATE_SERIAL:-} ]]; then
    [[ $mode == upgrade && -n ${EDGE_RELEASE_SHA256:-} && $EDGE_UPDATE_SERIAL =~ ^[1-9][0-9]{0,16}$ && ${EDGE_UPDATE_EXPIRES:-} =~ ^[1-9][0-9]{9,11}$ ]] || die 'invalid automatic update'
    (( EDGE_UPDATE_EXPIRES > $(date +%s) )) || die 'release expired while staging'
    if [[ -e $prefix/.update-serial ]]; then
        last=$(<"$prefix/.update-serial")
        [[ $last =~ ^[1-9][0-9]{0,16}$ ]] && (( EDGE_UPDATE_SERIAL > last )) || die 'stale automatic update'
    fi
    printf '%s\n' "$EDGE_UPDATE_SERIAL" >"$stage/serial"
    mv -Tf "$stage/serial" "$prefix/.update-serial"
fi
# The update templates are shared with edge-api. Keep existing administrator
# overrides, and remove only templates created by this transaction on rollback.
if [[ $component == node && $manager == systemd && -f $config/update.env ]]; then
    command -v openssl >/dev/null || die 'automatic updates require openssl'
    for u in edge-update@.service edge-update@.timer; do
        [[ ! -L $unitdir/$u && -s $stage/unpacked/$u ]] || die "unsafe or missing $u"
        if [[ ! -e $unitdir/$u ]]; then
            new_templates+=("$u")
        else
            [[ -f $unitdir/$u && -s $unitdir/$u ]] || die "invalid existing $u"
        fi
    done
fi
mv -T "$stage/unpacked" "$release"
rollback=1
for u in "${new_templates[@]}"; do install -m 0644 "$release/$u" "$unitdir/$u"; done
if (( new_env )); then
    [[ -d $config ]] || install -d -m 0755 "$config"
    printf 'EDGE_MODULES="%s"\n' "${node_flags[*]}" >"$stage/node.env"
    install -m 0600 "$stage/node.env" "$config/node.env"
fi
for u in "${activate[@]}"; do install -m "$service_mode" "$stage/$u.unit" "$unitdir/$u$suffix"; done
switch_release "$release"
manage reload
for u in "${activate[@]}"; do
    touched+=("$u")
    if [[ $mode == install ]]; then manage enable "$u"; fi
    # BIRD is supplied by the OS. Do not flap established sessions.
    if [[ $u == edge-bird ]]; then
        if [[ $manager == systemd || ${active[$u]} == no ]]; then manage start "$u"; fi
    elif [[ $manager == openrc && ${active[$u]} == no ]]; then
        manage start "$u"
    else
        manage restart "$u"
    fi
done
listening() {
    [[ -S $1 ]] && ss -Hxl | awk -v path="$1" '$1=="u_str" && $2=="LISTEN" && $5==path {found=1} END {exit !found}'
}
healthy() {
    local u code
    for u in "${units[@]}"; do
        manage is-active "$u" || return 1
        if [[ $manager == openrc ]]; then manage ready "$u" || return 1; fi
        case $u in
            edge-node-security) listening "$root/run/edge-node-security.sock" || return 1 ;;
            edge-bird) listening "$root/run/edge-bird/bird.ctl" || return 1 ;;
            edge-router) listening "$state/router/worker.sock" || return 1 ;;
            edge-proxy|edge-cdn)
                listening "$state/${u#edge-}/worker.sock" || return 1
                listening "$state/${u#edge-}/ingest.sock" || return 1 ;;
        esac
    done
    if [[ $component == api && -n ${EDGE_API_READY_CONFIG:-} ]]; then
        runuser -u edge-api -- "$prefix/current/edge-api" ready --config "$EDGE_API_READY_CONFIG" 9>&- || return 1
    fi
    if [[ -n $ready ]]; then
        code=$(curl -q --silent --proto =https --proto-redir =https --max-redirs 0 --max-time 2 --output /dev/null --write-out '%{http_code}' -- "$ready" 9>&-) || return 1
        [[ $code == 200 ]] || return 1
    fi
}
for attempt in {1..10}; do
    sleep 1
    if healthy; then
        rollback=0
        echo "$mode completed for $service $version"
        exit 0
    fi
done
die 'release readiness check failed'
