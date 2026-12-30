#!/usr/bin/env bash
# Initialize a cluster once, then issue a separate TLS certificate per endpoint.
set -euo pipefail
umask 077
shopt -s nullglob

fail() {
    printf '%s\n' "$*" >&2
    exit 2
}

require_new_path() {
    local path=$1 parent
    [[ -n $path && ! -e $path && ! -L $path ]] || fail "target path already exists or is a symlink"
    parent=$(dirname -- "$path")
    [[ -d $parent && ! -L $parent ]] || fail "parent directory must exist and not be a symlink"
}

sync_data() {
    sync -d -- "$1" >/dev/null 2>&1 || true
}

sync_directory() {
    sync -- "$1" >/dev/null 2>&1 || true
}

publish_new() {
    local source=$1 destination=$2
    [[ -f $source && ! -L $source ]] || fail "temporary file is missing"
    sync_data "$source"
    ln -- "$source" "$destination" 2>/dev/null || fail "target path appeared while publishing"
    rm -- "$source"
    sync_directory "$(dirname -- "$destination")"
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

created_dir=
workdir=
cleanup() {
    local status=$?
    if [[ -n $workdir && -d $workdir ]]; then
        rm -f -- "$workdir/server.pem" "$workdir/server.key" "$workdir/request.csr" \
            "$workdir/server.ext" "$workdir"/ca-*.pem "$workdir/count" 2>/dev/null || true
        rmdir -- "$workdir" 2>/dev/null || true
    fi
    if (( status != 0 )) && [[ -n $created_dir ]]; then
        rm -f -- "$created_dir/web.key" "$created_dir/control.key" \
            "$created_dir/machine-ca.key" "$created_dir/machine-ca.pem" \
            "$created_dir"/.init.* 2>/dev/null || true
        rmdir -- "$created_dir" 2>/dev/null || true
    fi
}
trap cleanup EXIT

case "${1:-}" in
    init)
        [[ $# == 2 ]] || fail 'usage: keys.sh init NEW_CLUSTER_DIRECTORY'
        directory=$2
        require_new_path "$directory"
        mkdir -m 700 -- "$directory" || fail "cannot create cluster directory"
        created_dir=$directory

        for purpose in web control; do
            temporary=$(mktemp "$directory/.init.XXXXXX")
            openssl rand -base64 48 | tr '+/' '-_' | tr -d '\n' > "$temporary"
            chmod 0600 "$temporary"
            publish_new "$temporary" "$directory/$purpose.key"
        done

        key_tmp=$(mktemp "$directory/.init.XXXXXX")
        cert_tmp=$(mktemp "$directory/.init.XXXXXX")
        openssl req -x509 -newkey ed25519 -nodes -days 3650 -subj '/CN=EdgePlatform Machine CA' \
            -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -keyout "$key_tmp" -out "$cert_tmp" >/dev/null 2>&1 || fail "machine CA generation failed"
        chmod 0600 "$key_tmp" "$cert_tmp"
        cert_public=$(openssl x509 -in "$cert_tmp" -noout -pubkey 2>/dev/null) || fail "invalid machine CA certificate"
        key_public=$(openssl pkey -in "$key_tmp" -pubout 2>/dev/null) || fail "invalid machine CA key"
        [[ $cert_public == "$key_public" ]] || fail "machine CA key does not match its certificate"
        openssl verify -CAfile "$cert_tmp" "$cert_tmp" >/dev/null 2>&1 || fail "machine CA self-verification failed"
        openssl x509 -in "$cert_tmp" -noout -checkend 0 >/dev/null 2>&1 || fail "machine CA is not currently valid"
        publish_new "$key_tmp" "$directory/machine-ca.key"
        publish_new "$cert_tmp" "$directory/machine-ca.pem"
        sync_directory "$directory"
        created_dir=
        ;;
    issue)
        [[ $# == 4 ]] || fail 'usage: keys.sh issue CLUSTER_DIRECTORY DNS_NAME NEW_SERVER_DIRECTORY'
        cluster=$2
        hostname=$3
        destination=$4
        [[ -d $cluster && ! -L $cluster ]] || fail 'cluster directory must be a real directory'
        [[ -f $cluster/machine-ca.pem && ! -L $cluster/machine-ca.pem ]] || fail 'machine CA certificate is missing or is a symlink'
        [[ -f $cluster/machine-ca.key && ! -L $cluster/machine-ca.key ]] || fail 'machine CA key is missing or is a symlink'
        require_new_path "$destination"
        # Accept a single lowercase DNS name. Never interpolate arbitrary extension text.
        label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
        [[ ${#hostname} -le 253 && $hostname =~ ^$label(\.$label)+$ && ! $hostname =~ ^[0-9.]+$ ]] ||
            fail 'expected a lowercase DNS name'

        parent=$(dirname -- "$destination")
        workdir=$(mktemp -d "$parent/.control.XXXXXX")
        chmod 0700 "$workdir"
        active_ca=$(find_active_ca "$cluster/machine-ca.pem" "$cluster/machine-ca.key" "$workdir") ||
            fail 'machine CA key does not match exactly one certificate in the bundle'
        openssl req -new -newkey ed25519 -nodes -subj '/CN=EdgePlatform Control' \
            -keyout "$workdir/server.key" -out "$workdir/request.csr" >/dev/null 2>&1 || fail "control key generation failed"
        printf '%s\n' "subjectAltName=DNS:$hostname" 'basicConstraints=critical,CA:FALSE' \
            'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$workdir/server.ext"
        openssl x509 -req -in "$workdir/request.csr" -CA "$active_ca" -CAkey "$cluster/machine-ca.key" \
            -set_serial "0x01$(openssl rand -hex 16)" -days 365 -extfile "$workdir/server.ext" \
            -out "$workdir/server.pem" >/dev/null 2>&1 || fail "control certificate signing failed"
        openssl verify -purpose sslserver -verify_hostname "$hostname" -CAfile "$cluster/machine-ca.pem" \
            "$workdir/server.pem" >/dev/null 2>&1 || fail "control certificate verification failed"
        chmod 0400 "$workdir/server.key"
        chmod 0600 "$workdir/server.pem"
        for item in "$workdir/server.key" "$workdir/server.pem"; do
            sync_data "$item"
        done
        rm -f -- "$workdir/request.csr" "$workdir/server.ext" "$workdir/count" "$workdir"/ca-*.pem
        mv -nT -- "$workdir" "$destination" 2>/dev/null || fail "target path appeared while publishing"
        [[ ! -e $workdir ]] || fail "target path appeared while publishing"
        sync_directory "$parent"
        workdir=
        ;;
    *)
        fail 'usage: keys.sh init NEW_CLUSTER_DIRECTORY | keys.sh issue CLUSTER_DIRECTORY DNS_NAME NEW_SERVER_DIRECTORY'
        ;;
esac
