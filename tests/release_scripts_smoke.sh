#!/usr/bin/env bash
# Exercise the shipped scripts without writing a host unit or starting services.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export work
mkdir "$work/bin"
cat >"$work/bin/systemctl" <<'SH'
#!/usr/bin/env bash
echo "$*" >> "$work/actions"
if [[ $1 == restart && -f $work/fail-start ]]; then
    rm "$work/fail-start"
    exit 1
fi
exit 0
SH
cat >"$work/bin/install" <<'SH'
#!/usr/bin/env bash
if [[ ${!#} == /etc/systemd/system/* ]]; then
    cp "$3" "$work/unit"
    exit
fi
exec /usr/bin/install "$@"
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
for tool in chown sleep; do
    printf '#!/usr/bin/env bash\nexit 0\n' >"$work/bin/$tool"
done
chmod +x "$work/bin/"*
export PATH="$work/bin:$PATH"
for component in api node; do
    service="edge-$component"
    prefix="$work/$service"
    archive="$PWD/dist/$service-linux-$(go env GOARCH).tar.gz"
    root="$service-linux-$(go env GOARCH)"
    tar -xzf "$archive" -C "$work" "$root/install.sh" "$root/upgrade.sh"
    "$work/$root/install.sh" "$component" "$archive" first "$prefix" >/dev/null
    [[ $(stat -Lc %a "$prefix/current") == 755 && -x $prefix/current/$service ]]
    grep -Fq "ExecStart=$prefix/current/$service " "$work/unit"
    upgrade() {
        "$prefix/current/upgrade.sh" "$component" "$1" "$2" "$prefix" https://replica.test/readyz >/dev/null
    }
    : >"$work/actions"
    printf 'incomplete' >"$work/bad.tar.gz"
    if upgrade "$work/bad.tar.gz" invalid 2>/dev/null; then exit 1; fi
    [[ ! -s $work/actions && $(readlink "$prefix/current") == "$prefix/releases/first" ]]
    touch "$work/warming"
    upgrade "$archive" second
    [[ $(stat -Lc %a "$prefix/current") == 755 && ! -f $work/warming ]]
    for failure in redirect fail-start; do
        : >"$work/actions"
        touch "$work/$failure"
        if upgrade "$archive" "failed-$failure" 2>/dev/null; then exit 1; fi
        rm -f "$work/$failure"
        [[ $(readlink "$prefix/current") == "$prefix/releases/second" ]]
        [[ $(grep -c "^restart $service.service$" "$work/actions") == 2 ]]
    done
    echo "OK  Packaged $component install, readable release, readiness retry and rollback"
done
