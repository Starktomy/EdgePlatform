#!/bin/sh
# Unified zero-Python EdgeNode bootstrapper for Alpine Linux (OpenRC) and systemd Linux distributions.
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

DEFAULT_ENDPOINTS=""
VERSION="v1.0.6"
SHA_ALPINE_AMD64="0000000000000000000000000000000000000000000000000000000000000000"
SHA_ALPINE_ARM64="0000000000000000000000000000000000000000000000000000000000000000"
SHA_LINUX_AMD64="0000000000000000000000000000000000000000000000000000000000000000"
SHA_LINUX_ARM64="0000000000000000000000000000000000000000000000000000000000000000"

write_default_ca() {
    cat <<'__EDGE_CA_EOF__' > "$1"
__EDGE_CA_PLACEHOLDER__
__EDGE_CA_EOF__
}

usage() {
    cat <<'HELP'
Usage: sh install-node.sh [--endpoints HOST:7443[,HOST:7443]] [--ca FILE]
  [--modules router,proxy,cdn] [--router-id IPv4]
  [--public-egress] [--cdn-listen IP:PORT] [--allow-origin IP:PORT ...] [--http3]
  [--archive FILE] [--token-file FILE]
  [--auto-update-url URL --auto-update-key FILE [--auto-update-channel NAME] [--auto-update-min-serial N]]
Use access instead of router for host IPs and WireGuard without BGP.
Default: controller only. Place the public machine-ca.pem and optional
enrollment.token in /root/edge-enroll, or use the personalized script and
enter the one-time token at the hidden prompt. Do not put tokens in argv.
HELP
}

fail() { printf '%s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || fail 'Run as root.'

OS_KIND=""
if [ -f /etc/alpine-release ] && [ -f /run/openrc/softlevel ]; then
    OS_KIND=alpine
elif [ -d /run/systemd/system ]; then
    OS_KIND=linux
else
    fail 'Requires Alpine Linux (OpenRC) or a Linux distribution running systemd.'
fi

MACHINE=$(uname -m)
case "$MACHINE" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
    *) fail 'Supported architectures: amd64, arm64.' ;;
esac

if [ "$OS_KIND" = alpine ]; then
    if [ "$ARCH" = amd64 ]; then DIGEST=$SHA_ALPINE_AMD64; else DIGEST=$SHA_ALPINE_ARM64; fi
else
    if [ "$ARCH" = amd64 ]; then DIGEST=$SHA_LINUX_AMD64; else DIGEST=$SHA_LINUX_ARM64; fi
fi

ENDPOINTS=$DEFAULT_ENDPOINTS
CA_FILE=""
MODULES=""
ROUTER_ID=""
CDN_LISTEN="0.0.0.0:443"
ALLOW_ORIGINS=""
HTTP3=0
PUBLIC_EGRESS=0
ARCHIVE_ARG=""
TOKEN_FILE=""
AUTO_UPDATE_REQUESTED=0
AUTO_UPDATE_URL=""
AUTO_UPDATE_KEY=""
AUTO_UPDATE_CHANNEL="stable"
AUTO_UPDATE_MIN_SERIAL="1"

while [ $# -gt 0 ]; do
    case "$1" in --auto-update-*) AUTO_UPDATE_REQUESTED=1 ;; esac
    case "$1" in
        -h|--help) usage; exit 0 ;;
        --endpoints) [ $# -ge 2 ] || fail "Missing value for $1"; ENDPOINTS=$2; shift 2 ;;
        --ca) [ $# -ge 2 ] || fail "Missing value for $1"; CA_FILE=$2; shift 2 ;;
        --modules) [ $# -ge 2 ] || fail "Missing value for $1"; MODULES=$2; shift 2 ;;
        --router-id) [ $# -ge 2 ] || fail "Missing value for $1"; ROUTER_ID=$2; shift 2 ;;
        --cdn-listen) [ $# -ge 2 ] || fail "Missing value for $1"; CDN_LISTEN=$2; shift 2 ;;
        --allow-origin) [ $# -ge 2 ] || fail "Missing value for $1"; ALLOW_ORIGINS="$ALLOW_ORIGINS $2"; shift 2 ;;
        --http3) HTTP3=1; shift ;;
        --public-egress) PUBLIC_EGRESS=1; shift ;;
        --archive) [ $# -ge 2 ] || fail "Missing value for $1"; ARCHIVE_ARG=$2; shift 2 ;;
        --token-file) [ $# -ge 2 ] || fail "Missing value for $1"; TOKEN_FILE=$2; shift 2 ;;
        --auto-update-url) [ $# -ge 2 ] || fail "Missing value for $1"; AUTO_UPDATE_URL=$2; shift 2 ;;
        --auto-update-key) [ $# -ge 2 ] || fail "Missing value for $1"; AUTO_UPDATE_KEY=$2; shift 2 ;;
        --auto-update-channel) [ $# -ge 2 ] || fail "Missing value for $1"; AUTO_UPDATE_CHANNEL=$2; shift 2 ;;
        --auto-update-min-serial) [ $# -ge 2 ] || fail "Missing value for $1"; AUTO_UPDATE_MIN_SERIAL=$2; shift 2 ;;
        *) fail "Unknown option: $1" ;;
    esac
done

if [ "$AUTO_UPDATE_REQUESTED" = 1 ]; then
    [ -n "$AUTO_UPDATE_URL" ] && [ -n "$AUTO_UPDATE_KEY" ] ||
        fail 'Automatic updates require both --auto-update-url and --auto-update-key.'
fi
case ",$MODULES," in
    *,access,*)
        [ -z "$ROUTER_ID" ] || fail 'The access worker does not take a router ID.'
        case ",$MODULES," in *,router,*) fail 'Select only one of access and router.' ;; esac
        ;;
esac
[ -n "$ENDPOINTS" ] || fail 'Supply --endpoints control.example.net:7443'
for file in /etc/edge-node /opt/edge-node/current /etc/init.d/edge-node /etc/systemd/system/edge-node.service; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        fail "Existing installation at $file. Use the upgrade or recovery procedure."
    fi
done

ensure_host_tools() {
    if [ "$OS_KIND" = alpine ]; then
        pkgs="bash ca-certificates coreutils curl diffutils findutils flock runuser setpriv shadow tar util-linux-misc"
        case ",$MODULES," in
            *,cdn,*|*,proxy,*|*,router,*|*,access,*) pkgs="$pkgs iproute2-ss libgcc" ;;
        esac
        case ",$MODULES," in
            *,router,*) pkgs="$pkgs bird2 iproute2 wireguard-tools-wg" ;;
            *,access,*) pkgs="$pkgs iproute2 wireguard-tools-wg" ;;
        esac
        [ -z "$AUTO_UPDATE_URL" ] || pkgs="$pkgs openssl"
        # shellcheck disable=SC2086
        apk add --no-cache $pkgs
        return
    fi
    missing=""
    [ -z "$AUTO_UPDATE_URL" ] || command -v openssl >/dev/null 2>&1 || missing="$missing openssl"
    command -v curl >/dev/null 2>&1 || missing="$missing curl"
    command -v tar >/dev/null 2>&1 || missing="$missing tar"
    command -v flock >/dev/null 2>&1 || missing="$missing util-linux"
    command -v sha256sum >/dev/null 2>&1 || missing="$missing coreutils"
    case ",$MODULES," in
        *,cdn,*|*,proxy,*|*,router,*|*,access,*) command -v ss >/dev/null 2>&1 || missing="$missing iproute2" ;;
    esac
    case ",$MODULES," in
        *,access,*) command -v wg >/dev/null 2>&1 || missing="$missing wireguard-tools" ;;
        *,router,*)
            command -v bird >/dev/null 2>&1 || missing="$missing bird2"
            command -v wg >/dev/null 2>&1 || missing="$missing wireguard-tools"
            ;;
    esac
    if [ -n "$missing" ]; then
        if command -v apt-get >/dev/null 2>&1; then
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            # shellcheck disable=SC2086
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ca-certificates $missing
        elif command -v dnf >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            dnf install -y -q ca-certificates $missing
        elif command -v yum >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            yum install -y -q ca-certificates $missing
        else
            fail "Missing required tools ($missing) and no supported package manager found."
        fi
    fi
}

ensure_host_tools
umask 077
mkdir -p /opt
chmod 0755 /opt
TMPDIR=$(mktemp -d /opt/edge-bootstrap-XXXXXX)
cleanup() { rm -rf -- "$TMPDIR"; }
trap cleanup EXIT INT TERM HUP

NAME="edge-node-${OS_KIND}-${ARCH}"
ARCHIVE="$TMPDIR/${NAME}.tar.gz"
if [ -n "$ARCHIVE_ARG" ]; then
    [ -f "$ARCHIVE_ARG" ] && [ ! -L "$ARCHIVE_ARG" ] || fail 'Expected a regular archive file.'
    cp -- "$ARCHIVE_ARG" "$ARCHIVE"
    ACTUAL=$(sha256sum "$ARCHIVE" | awk '{print $1}')
    if [ "$DIGEST" != "0000000000000000000000000000000000000000000000000000000000000000" ]; then
        [ "$ACTUAL" = "$DIGEST" ] || fail 'Archive SHA-256 mismatch.'
    fi
    DIGEST=$ACTUAL
else
    [ "$DIGEST" != "0000000000000000000000000000000000000000000000000000000000000000" ] ||
        fail 'Download the checksum-pinned install-node.sh from the GitHub release or pass --archive.'
    URL="https://github.com/Starktomy/EdgePlatform/releases/download/${VERSION}/${NAME}.tar.gz"
    curl -q -fsSL --proto =https --proto-redir =https --max-filesize 268435456 \
        --retry 3 --connect-timeout 15 --max-time 300 -o "$ARCHIVE" "$URL"
    ACTUAL=$(sha256sum "$ARCHIVE" | awk '{print $1}')
    [ "$ACTUAL" = "$DIGEST" ] || fail 'Archive SHA-256 mismatch.'
fi

tar --no-same-owner -xzf "$ARCHIVE" -C "$TMPDIR" "${NAME}/edge-node"

if [ -z "$CA_FILE" ]; then
    mkdir -m 0700 -p /root/edge-enroll
    CA_CANDIDATE="$TMPDIR/machine-ca.pem"
    write_default_ca "$CA_CANDIDATE"
    if ! grep -Fq "__EDGE_CA_PLACEHOLDER__" "$CA_CANDIDATE"; then
        chmod 0644 "$CA_CANDIDATE"
        CA_FILE=$CA_CANDIDATE
    elif [ -f /root/edge-enroll/machine-ca.pem ]; then
        CA_FILE=/root/edge-enroll/machine-ca.pem
    else
        fail 'Supply the public machine CA with --ca /root/machine-ca.pem.'
    fi
fi

set -- --archive "$ARCHIVE" --archive-sha256 "$DIGEST" --version "$VERSION" \
    --endpoints "$ENDPOINTS" --ca "$CA_FILE" --modules "$MODULES" --cdn-listen "$CDN_LISTEN"
[ -z "$ROUTER_ID" ] || set -- "$@" --router-id "$ROUTER_ID"
[ "$HTTP3" = 0 ] || set -- "$@" --http3
[ "$PUBLIC_EGRESS" = 0 ] || set -- "$@" --public-egress
[ -z "$TOKEN_FILE" ] || set -- "$@" --token-file "$TOKEN_FILE"
for origin in $ALLOW_ORIGINS; do
    set -- "$@" --allow-origin "$origin"
done
if [ -n "$AUTO_UPDATE_URL" ]; then
    set -- "$@" --auto-update-url "$AUTO_UPDATE_URL" --auto-update-key "$AUTO_UPDATE_KEY" \
        --auto-update-channel "$AUTO_UPDATE_CHANNEL" --auto-update-min-serial "$AUTO_UPDATE_MIN_SERIAL"
fi

"$TMPDIR/${NAME}/edge-node" install "$@"
if [ "$OS_KIND" = alpine ]; then
    rc-service edge-node ready
else
    systemctl is-active --quiet edge-node.service
fi
printf 'Installed EdgeNode %s (%s/%s) with %s\n' "$VERSION" "$OS_KIND" "$ARCH" "${MODULES:-controller only}"
printf 'Check the new session and a probe receipt in EdgeConsole.\n'
