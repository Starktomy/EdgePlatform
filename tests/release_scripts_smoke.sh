#!/usr/bin/env bash
# Exercise the packaged scripts without writing host units or starting daemons.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export work EDGE_SYSTEM_ROOT="$work/system"
units="$EDGE_SYSTEM_ROOT/etc/systemd/system"
config="$EDGE_SYSTEM_ROOT/etc/edge-node"
state="$EDGE_SYSTEM_ROOT/var/lib/edge-node"
mkdir -p "$work/bin" "$units" "$config" "$EDGE_SYSTEM_ROOT/usr/sbin"
cat >"$work/bin/systemctl" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$work/actions"
unit=${!#}
case $1 in
    is-active) [[ -e $work/$unit.running ]] ;;
    is-enabled) [[ -e $work/$unit.enabled ]] ;;
    enable) touch "$work/$unit.enabled" ;;
    disable) rm -f "$work/$unit.enabled" ;;
    start|restart)
        if [[ -f $work/fail-$unit ]]; then
            rm -f "$work/fail-$unit" "$work/$unit.running"
            exit 1
        fi
        touch "$work/$unit.running" ;;
    stop) rm -f "$work/$unit.running" ;;
    daemon-reload) exit 0 ;;
    *) exit 1 ;;
esac
SH
cat >"$work/bin/curl" <<'SH'
#!/usr/bin/env bash
if [[ -f $work/warming ]]; then
    rm "$work/warming"
    echo 503
elif [[ -f $work/redirect ]]; then
    echo 302
else
    echo 200
fi
SH
cat >"$work/bin/runuser" <<'SH'
#!/usr/bin/env bash
[[ $1 == -u && $2 == edge-node && $3 == -- ]] || exit 1
shift 3
exec "$@"
SH
for tool in chown sleep; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"$work/bin/$tool"
done
ln -s "$(command -v bird || command -v true)" "$EDGE_SYSTEM_ROOT/usr/sbin/bird"
if [[ ! -x $EDGE_SYSTEM_ROOT/usr/sbin/bird ]]; then ln -sf /bin/true "$EDGE_SYSTEM_ROOT/usr/sbin/bird"; fi
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"
for component in api node; do
    service="edge-$component"
    prefix="$work/$service"
    archive="$PWD/dist/$service-linux-$(go env GOARCH).tar.gz"
    root="$service-linux-$(go env GOARCH)"
    tar -xzf "$archive" -C "$work" "$root/install.sh" "$root/upgrade.sh"
    export EDGE_RELEASE_SHA256
    EDGE_RELEASE_SHA256=$(sha256sum < "$archive" | cut -d' ' -f1)
    : >"$work/actions"
    if EDGE_RELEASE_SHA256=$(printf %064d 0) "$work/$root/install.sh" "$component" "$archive" first "$prefix" 2>/dev/null; then exit 1; fi
    [[ ! -s $work/actions && ! -e $prefix/current ]]
    touch "$work/fail-$service.service"
    if "$work/$root/install.sh" "$component" "$archive" first "$prefix" 2>/dev/null; then exit 1; fi
    [[ ! -L $prefix/current && ! -e $units/$service.service && ! -e $work/$service.service.enabled ]]
    "$work/$root/install.sh" "$component" "$archive" first "$prefix" >/dev/null
    [[ $(stat -Lc %a "$prefix/current") == 755 && -x $prefix/current/$service ]]
    grep -Fq "ExecStart=$prefix/current/$service " "$units/$service.service"
    [[ ! -e $units/edge-bird.service && ! -e $units/edge-proxy.service ]]
    upgrade() {
        "$prefix/current/upgrade.sh" "$component" "$1" "$2" "$prefix" https://replica.test/readyz >/dev/null
    }
    : >"$work/actions"
    printf 'incomplete' >"$work/bad.tar.gz"
    if upgrade "$work/bad.tar.gz" invalid 2>/dev/null; then exit 1; fi
    [[ ! -s $work/actions && $(readlink "$prefix/current") == "$prefix/releases/first" ]]
    echo '# obsolete' >>"$units/$service.service"
    touch "$work/warming"
    upgrade "$archive" second
    [[ $(stat -Lc %a "$prefix/current") == 755 && ! -f $work/warming ]]
    if grep -q obsolete "$units/$service.service"; then exit 1; fi
    echo '# previous' >>"$units/$service.service"
    for failure in redirect "fail-$service.service"; do
        : >"$work/actions"
        touch "$work/$failure"
        if upgrade "$archive" "failed-$failure" 2>/dev/null; then exit 1; fi
        rm -f "$work/$failure"
        [[ $(readlink "$prefix/current") == "$prefix/releases/second" ]]
        [[ $(grep -c "^restart $service.service$" "$work/actions") == 2 ]]
        grep -q previous "$units/$service.service"
    done
    echo "OK  Packaged $component digest, install, unit refresh, readiness retry and rollback"
done

prefix="$work/full-node"
rm -f "$units/edge-node.service" "$work/edge-node.service."*
echo 'EDGE_CDN_ARGS=example' >"$config/cdn.env"
echo 'EDGE_PROXY_ARGS=example' >"$config/proxy.env"
python3 - "$EDGE_SYSTEM_ROOT" <<'PY'
import pathlib, socket, sys
for f in ["run/edge-bird/bird.ctl", *["var/lib/edge-node/"+d+"/worker.sock" for d in ("router","proxy","cdn")]]:
    p=pathlib.Path(sys.argv[1])/f
    p.parent.mkdir(parents=True, exist_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(p))
PY
if EDGE_NODE_MODULES=router,unknown "$work/$root/install.sh" node "$archive" first "$prefix" 2>/dev/null; then exit 1; fi
[[ ! -e $config/node.env ]]
EDGE_NODE_MODULES=router,proxy,cdn EDGE_ROUTER_ID=192.0.2.5 "$work/$root/install.sh" node "$archive" first "$prefix"
grep -q -- '--routing-state /var/lib/edge-node/router --proxy-state /var/lib/edge-node/proxy --cdn-state /var/lib/edge-node/cdn' "$config/node.env"
grep -q 'router id 192.0.2.5' "$state/bird/edge.conf"
for unit in edge-node edge-router edge-bird edge-proxy edge-cdn; do
    [[ -f $units/$unit.service && -e $work/$unit.service.enabled && -e $work/$unit.service.running ]]
    echo '# preserve me' >>"$units/$unit.service"
done
: >"$work/actions"
touch "$work/fail-edge-proxy.service"
if upgrade "$archive" broken 2>/dev/null; then exit 1; fi
[[ $(readlink "$prefix/current") == "$prefix/releases/first" ]]
[[ $(grep -c '^restart edge-proxy.service$' "$work/actions") == 2 ]]
for file in "$units"/edge-{node,router,bird,proxy,cdn}.service; do grep -q 'preserve me' "$file"; done
rm "$state/cdn/worker.sock"
if upgrade "$archive" offline 2>/dev/null; then exit 1; fi
[[ $(readlink "$prefix/current") == "$prefix/releases/first" ]]
if grep -Eq '^(restart|stop) edge-bird.service' "$work/actions"; then exit 1; fi
echo 'OK  Per-host worker selection, BIRD bootstrap, failed proxy and missing CDN socket recovery'
