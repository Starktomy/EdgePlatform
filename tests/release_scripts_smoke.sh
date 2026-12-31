#!/usr/bin/env bash
# Exercise the packaged scripts without writing host units or starting daemons.
set -euo pipefail
work=$(mktemp -d)
cleanup() {
    if [[ -n ${listener_pid:-} ]]; then
        kill "$listener_pid" 2>/dev/null || true
        wait "$listener_pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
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
python3 - "$EDGE_SYSTEM_ROOT" <<'PY' &
import pathlib, signal, socket, sys
listeners = []
for f in ["run/edge-bird/bird.ctl", "var/lib/edge-node/cdn/ingest.sock", "var/lib/edge-node/proxy/ingest.sock", *["var/lib/edge-node/"+d+"/worker.sock" for d in ("router","proxy","cdn")]]:
    p=pathlib.Path(sys.argv[1])/f
    p.parent.mkdir(parents=True, exist_ok=True)
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(p))
    listener.listen()
    listeners.append(listener)
signal.pause()
PY
listener_pid=$!
# Leaf access uses the routing socket without installing or requiring BIRD.
leaf="$work/access-node"
if EDGE_NODE_MODULES=access,router "$work/$root/install.sh" node "$archive" invalid "$leaf" 2>/dev/null; then exit 1; fi
mv "$EDGE_SYSTEM_ROOT/usr/sbin/bird" "$work/saved-bird"
EDGE_NODE_MODULES=access "$work/$root/install.sh" node "$archive" first "$leaf"
grep -q -- '--access-state /var/lib/edge-node/router' "$config/node.env"
grep -q -- '--host-only$' "$units/edge-router.service"
if grep -q 'edge-bird' "$units/edge-router.service"; then exit 1; fi
[[ ! -e $units/edge-bird.service && ! -e $state/bird/edge.conf ]]
"$leaf/current/upgrade.sh" --controller-only node "$archive" second "$leaf"
touch "$work/fail-edge-node.service"
if "$leaf/current/upgrade.sh" node "$archive" failed "$leaf" 2>/dev/null; then exit 1; fi
[[ $(readlink "$leaf/current") == "$leaf/releases/second" && ! -e $units/edge-bird.service ]]
grep -q -- '--host-only$' "$units/edge-router.service"
rm -f "$units/edge-router.service" "$units/edge-node.service" "$config/node.env" "$work/edge-router.service."* "$work/edge-node.service."*
mv "$work/saved-bird" "$EDGE_SYSTEM_ROOT/usr/sbin/bird"
echo 'OK  Access-only install, upgrade and rollback do not require BIRD'
if EDGE_NODE_MODULES=router,unknown "$work/$root/install.sh" node "$archive" first "$prefix" 2>/dev/null; then exit 1; fi
[[ ! -e $config/node.env ]]
touch "$config/update.env"
touch "$work/fail-edge-node.service"
if EDGE_NODE_MODULES=proxy "$work/$root/install.sh" node "$archive" interrupted "$prefix" 2>/dev/null; then exit 1; fi
[[ ! -e $units/edge-update@.service && ! -e $units/edge-update@.timer && ! -e $config/node.env ]]
EDGE_NODE_MODULES=router,proxy,cdn EDGE_ROUTER_ID=192.0.2.5 "$work/$root/install.sh" node "$archive" first "$prefix"
grep -q -- '--routing-state /var/lib/edge-node/router --proxy-state /var/lib/edge-node/proxy --cdn-state /var/lib/edge-node/cdn' "$config/node.env"
for unit in edge-update@.service edge-update@.timer; do cmp "$prefix/current/$unit" "$units/$unit"; done
grep -q 'router id 192.0.2.5' "$state/bird/edge.conf"
for unit in edge-node edge-router edge-bird edge-proxy edge-cdn; do
    [[ -f $units/$unit.service && -e $work/$unit.service.enabled && -e $work/$unit.service.running ]]
done
: >"$work/actions"
"$prefix/current/upgrade.sh" --controller-only node "$archive" controller "$prefix"
grep -qx 'restart edge-node.service' "$work/actions"
if grep -Eq '^(start|stop|restart) edge-(bird|router|proxy|cdn).service' "$work/actions"; then exit 1; fi
touch "$work/fail-edge-node.service"
if upgrade "$archive" bad-controller 2>/dev/null; then exit 1; fi
[[ $(readlink "$prefix/current") == "$prefix/releases/controller" ]]
if grep -Eq '^(start|stop|restart) edge-(bird|router|proxy|cdn).service' "$work/actions"; then exit 1; fi
echo 'OK  Controller upgrade and rollback leave all healthy, identical workers running'
for module in cdn proxy; do
    mv "$state/$module/ingest.sock" "$state/$module/ingest.offline"
    if upgrade "$archive" "missing-$module-ingest" 2>/dev/null; then exit 1; fi
    [[ $(readlink "$prefix/current") == "$prefix/releases/controller" ]]
    mv "$state/$module/ingest.offline" "$state/$module/ingest.sock"
done
echo 'OK  Missing local ingest prevents readiness with worker sockets still active'
echo '# preserve me' >>"$units/edge-proxy.service"
: >"$work/actions"
if "$prefix/current/upgrade.sh" --controller-only node "$archive" changed "$prefix" 2>/dev/null; then exit 1; fi
if grep -Eq '^(start|stop|restart|daemon-reload)' "$work/actions"; then exit 1; fi
touch "$work/fail-edge-proxy.service"
if upgrade "$archive" broken 2>/dev/null; then exit 1; fi
[[ $(readlink "$prefix/current") == "$prefix/releases/controller" ]]
[[ $(grep -c '^restart edge-proxy.service$' "$work/actions") == 2 ]]
grep -q 'preserve me' "$units/edge-proxy.service"
if grep -Eq '^(start|stop|restart) edge-(bird|router|cdn).service' "$work/actions"; then exit 1; fi
kill "$listener_pid"
wait "$listener_pid" || true
listener_pid=
[[ -S $state/cdn/worker.sock ]]
if upgrade "$archive" offline 2>/dev/null; then exit 1; fi
[[ $(readlink "$prefix/current") == "$prefix/releases/controller" ]]
if grep -Eq '^(restart|stop) edge-bird.service' "$work/actions"; then exit 1; fi
echo 'OK  Per-host worker selection, BIRD bootstrap, failed proxy and stale socket recovery'

# Validate an actual signed update, the pinned component and the replay guard.
prefix="$EDGE_SYSTEM_ROOT/opt/edge-api"
mkdir -p "$prefix" "$EDGE_SYSTEM_ROOT/etc/edge-api" "$work/channel"
ln -s "$work/edge-api/current" "$prefix/current"
openssl genpkey -algorithm ED25519 -out "$work/private.pem"
openssl pkey -in "$work/private.pem" -pubout -out "$EDGE_SYSTEM_ROOT/etc/edge-api/update.pub"
export EDGE_UPDATE_URL=https://releases.test EDGE_UPDATE_CHANNEL=canary EDGE_UPDATE_MIN_SERIAL=7 EDGE_READY_URL=https://replica.test/readyz
arch=$(go env GOARCH)
archive="$PWD/dist/edge-api-linux-$arch.tar.gz"
digest=$(sha256sum < "$archive" | cut -d' ' -f1)
manifest="$work/channel/edge-api-linux-$arch.release"
expires=$(( $(date +%s) + 600 ))
cat >"$work/bin/curl" <<'SH'
#!/usr/bin/env bash
if [[ ${!#} == "$EDGE_READY_URL" ]]; then echo 200; exit; fi
while [[ $1 != --output ]]; do shift; done
[[ $4 == "https://releases.test/canary/"* ]] || exit 1
cp "$work/channel/${4##*/}" "$2" || exit 1
echo 200
SH
sign_release() {
    echo "edge-v1 $1 $arch canary $2 $3 $digest" >"$manifest"
    openssl pkeyutl -sign -inkey "$work/private.pem" -rawin -in "$manifest" -out "$manifest.sig"
}
auto_update() { "$prefix/current/auto-update.sh" api; }
reject_update() {
    if auto_update >/dev/null 2>&1; then echo 'accepted invalid release' >&2; exit 1; fi
}
cp "$archive" "$work/channel/$digest.tar.gz"
sign_release node 7 "$expires"
reject_update
sign_release api 6 "$expires"
reject_update
sign_release api 7 1700000000
reject_update
sign_release api 7 "$expires"
echo corrupt >>"$manifest.sig"
reject_update
sign_release api 7 "$expires"
echo corrupt >>"$work/channel/$digest.tar.gz"
reject_update
[[ ! -f $prefix/.update-serial ]]
cp "$archive" "$work/channel/$digest.tar.gz"
auto_update
[[ $(readlink "$prefix/current") == "$prefix/releases/auto-7" ]]
sign_release api 8 "$expires"
touch "$work/fail-edge-api.service"
reject_update
[[ $(readlink "$prefix/current") == "$prefix/releases/auto-7" ]]
: >"$work/actions"
auto_update
sign_release api 7 "$expires"
auto_update
[[ ! -s $work/actions && $(<"$prefix/.update-serial") == 8 ]]
sed "s|/opt/edge-%i/current|$prefix/current|" "$prefix/current/edge-update@.service" >"$work/edge-update@.service"
cp "$prefix/current/edge-update@.timer" "$work"
systemd-analyze verify --man=no "$work/edge-update@api.service" "$work/edge-update@api.timer"
echo 'OK  Ed25519 signature, expiry, wrong audience, tamper rejection and replay after rollback'

# An authentic glibc signature must not authorize a musl package and vice versa.
touch "$EDGE_SYSTEM_ROOT/etc/alpine-release"
cp "$EDGE_SYSTEM_ROOT/etc/edge-api/update.pub" "$EDGE_SYSTEM_ROOT/etc/edge-node/update.pub"
manifest="$work/channel/edge-node-alpine-$arch.release"
auto_update() { "$prefix/current/auto-update.sh" node; }
mkdir -p "$EDGE_SYSTEM_ROOT/opt/edge-node/current"
cat >"$EDGE_SYSTEM_ROOT/opt/edge-node/current/upgrade.sh" <<'SH'
#!/usr/bin/env bash
[[ $1 == node && $3 == auto-9 && $EDGE_UPDATE_SERIAL == 9 && $(sha256sum < "$2") == "$EDGE_RELEASE_SHA256  -" ]]
SH
chmod +x "$EDGE_SYSTEM_ROOT/opt/edge-node/current/upgrade.sh"
sign_release node 9 "$expires"
reject_update
sign_release node-alpine 9 "$expires"
auto_update
rm "$EDGE_SYSTEM_ROOT/etc/alpine-release"
cp "$manifest" "$work/channel/edge-node-linux-$arch.release"
cp "$manifest.sig" "$work/channel/edge-node-linux-$arch.release.sig"
reject_update
echo 'OK  Separate signed update scopes for Alpine and systemd nodes'
