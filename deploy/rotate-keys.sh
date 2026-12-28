#!/usr/bin/env bash
# Stage a cluster key rotation without changing active material in place.
set -euo pipefail
umask 077
shopt -s nullglob

fail() {
    printf '%s\n' "$*" >&2
    exit 2
}

sync_data() {
    sync -d -- "$1" >/dev/null 2>&1 || true
}

sync_directory() {
    sync -- "$1" >/dev/null 2>&1 || true
}

publish_new() {
    local source=$1 destination=$2
    [[ -f $source && ! -L $source ]] || fail 'temporary file is missing'
    sync_data "$source"
    ln -- "$source" "$destination" 2>/dev/null || fail "target path appeared while publishing"
    rm -- "$source"
    sync_directory "$(dirname -- "$destination")"
}

require_regular() {
    [[ -f $1 && ! -L $1 ]] || fail "expected a regular non-symlink file: $1"
}

find_active_ca() {
    local bundle=$1 key=$2 work=$3
    local key_public cert_public cert
    local matches=()
    key_public=$(openssl pkey -in "$key" -pubout 2>/dev/null) || return 1
    awk -v dir="$work" '
        /^-----BEGIN CERTIFICATE-----/ { n++; file=sprintf("%s/ca-%02d.pem", dir, n) }
        n { print > file }
        /^-----END CERTIFICATE-----/ { if (file != "") close(file) }
        END { print n + 0 > (dir "/count") }
    ' "$bundle"
    for cert in "$work"/ca-*.pem; do
        cert_public=$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null) || return 1
        if [[ $cert_public == "$key_public" ]]; then
            matches+=("$cert")
        fi
    done
    [[ ${#matches[@]} == 1 ]] || return 1
    printf '%s\n' "${matches[0]}"
}

cleanup_paths=()
cleanup() {
    local path
    for path in "${cleanup_paths[@]}"; do
        rm -f -- "$path" 2>/dev/null || true
    done
}
trap cleanup EXIT

[[ $# == 2 ]] || fail 'usage: rotate-keys.sh CLUSTER_DIRECTORY web|control|machine_ca'
cluster=$1
purpose=$2
[[ $purpose == web || $purpose == control || $purpose == machine_ca ]] ||
    fail 'purpose must be web, control or machine_ca'
[[ -d $cluster && ! -L $cluster ]] || fail 'cluster directory must be a real directory'
mode=$(stat -c '%a' -- "$cluster") || fail 'cannot inspect cluster directory'
(( (8#$mode & 022) == 0 )) || fail 'cluster directory must not be group or world writable'

if [[ $purpose == web || $purpose == control ]]; then
    current="$cluster/$purpose.key"
    next="$cluster/$purpose.key.next"
    require_regular "$current"
    [[ ! -e $next && ! -L $next ]] || fail 'a staged key already exists'
    temporary=$(mktemp "$cluster/.rotate.XXXXXX")
    cleanup_paths+=("$temporary")
    openssl rand -base64 48 | tr '+/' '-_' | tr -d '\n' > "$temporary"
    chmod 0400 "$temporary"
    cmp -s -- "$temporary" "$current" && fail 'generated key unexpectedly matches the active key'
    publish_new "$temporary" "$next"
    cleanup_paths=()
    printf 'purpose=%s\nstaged_file=%s\n' "$purpose" "$next"
    printf 'next_step=edge-api keys stage --config CONFIG --purpose %s\n' "$purpose"
    exit 0
fi

active_cert="$cluster/machine-ca.pem"
active_key="$cluster/machine-ca.key"
next_cert="$cluster/machine-ca.pem.next"
next_key="$cluster/machine-ca.key.next"
require_regular "$active_cert"
require_regular "$active_key"
[[ ! -e $next_cert && ! -L $next_cert && ! -e $next_key && ! -L $next_key ]] ||
    fail 'a staged machine CA already exists'

workdir=$(mktemp -d "$cluster/.rotate-ca.XXXXXX")
cleanup_paths+=("$workdir")
ca_key=$(mktemp "$cluster/.rotate.XXXXXX")
ca_cert=$(mktemp "$cluster/.rotate.XXXXXX")
bundle_tmp=$(mktemp "$cluster/.rotate.XXXXXX")
cleanup_paths+=("$ca_key" "$ca_cert" "$bundle_tmp")
find_active_ca "$active_cert" "$active_key" "$workdir" >/dev/null ||
    fail 'active machine CA key does not match exactly one certificate in the bundle'

openssl req -x509 -newkey ed25519 -nodes -days 3650 -subj '/CN=EdgePlatform Machine CA' \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$ca_key" -out "$ca_cert" >/dev/null 2>&1 || fail 'machine CA generation failed'
cert_public=$(openssl x509 -in "$ca_cert" -noout -pubkey 2>/dev/null) || fail 'invalid new machine CA certificate'
key_public=$(openssl pkey -in "$ca_key" -pubout 2>/dev/null) || fail 'invalid new machine CA key'
[[ $cert_public == "$key_public" ]] || fail 'new machine CA key does not match its certificate'
openssl verify -CAfile "$ca_cert" "$ca_cert" >/dev/null 2>&1 || fail 'new machine CA self-verification failed'
openssl x509 -in "$ca_cert" -noout -checkend 0 >/dev/null 2>&1 || fail 'new machine CA is not currently valid'
cmp -s -- "$ca_cert" "$active_cert" && fail 'generated machine CA unexpectedly matches the active CA'

# Put the new signing certificate first and retain every existing verification
# certificate. The API stage command verifies the active signing key identifies
# exactly one bundle member and rejects untracked CA certificates.
cat -- "$ca_cert" "$active_cert" > "$bundle_tmp"
chmod 0400 "$ca_key" "$bundle_tmp"

published_key=0
published_cert=0
cleanup_machine_ca() {
    local status=$? path
    for path in "${cleanup_paths[@]}"; do
        rm -f -- "$path" 2>/dev/null || true
    done
    if (( status != 0 )); then
        if [[ $published_cert == 1 ]]; then
            rm -f -- "$next_cert" 2>/dev/null || true
        fi
        if [[ $published_key == 1 ]]; then
            rm -f -- "$next_key" 2>/dev/null || true
        fi
    fi
    if [[ -d $workdir ]]; then
        rm -f -- "$workdir"/ca-*.pem "$workdir/count" 2>/dev/null || true
        rmdir -- "$workdir" 2>/dev/null || true
    fi
}
trap cleanup_machine_ca EXIT

publish_new "$ca_key" "$next_key"
published_key=1
publish_new "$bundle_tmp" "$next_cert"
published_cert=1
printf 'purpose=machine_ca\nstaged_cert=%s\nstaged_key=%s\n' "$next_cert" "$next_key"
printf 'next_step=edge-api keys stage --config CONFIG --purpose machine_ca\n'
