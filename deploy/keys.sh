#!/usr/bin/env bash
# Initialize a cluster once, then issue a separate TLS certificate per endpoint.
set -euo pipefail
umask 077
case "${1:-}" in
    init)
        [[ $# == 2 ]] || { echo 'usage: keys.sh init NEW_CLUSTER_DIRECTORY' >&2; exit 2; }
        mkdir -m 700 -- "$2"
        for purpose in web control; do
            openssl rand -base64 48 | tr '+/' '-_' | tr -d '\n' > "$2/$purpose.key"
        done
        openssl req -x509 -newkey ed25519 -nodes -days 3650 -subj '/CN=EdgePlatform Machine CA' \
            -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -keyout "$2/machine-ca.key" -out "$2/machine-ca.pem"
        ;;
    issue)
        [[ $# == 4 ]] || { echo 'usage: keys.sh issue CLUSTER_DIRECTORY DNS_NAME NEW_SERVER_DIRECTORY' >&2; exit 2; }
        # Accept a single DNS name. Never interpolate arbitrary extension text.
        label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
        [[ ${#3} -le 253 && $3 =~ ^$label(\.$label)+$ && ! $3 =~ ^[0-9.]+$ ]] ||
            { echo 'expected a lowercase DNS name' >&2; exit 2; }
        mkdir -m 700 -- "$4"
        openssl req -new -newkey ed25519 -nodes -subj '/CN=EdgePlatform Control' \
            -keyout "$4/server.key" -out "$4/request.csr"
        printf '%s\n' "subjectAltName=DNS:$3" 'basicConstraints=critical,CA:FALSE' \
            'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > "$4/server.ext"
        openssl x509 -req -in "$4/request.csr" -CA "$2/machine-ca.pem" -CAkey "$2/machine-ca.key" \
            -set_serial "0x01$(openssl rand -hex 16)" -days 365 -extfile "$4/server.ext" -out "$4/server.pem"
        openssl verify -purpose sslserver -verify_hostname "$3" -CAfile "$2/machine-ca.pem" "$4/server.pem"
        rm -- "$4/request.csr" "$4/server.ext"
        ;;
    *) echo 'usage: keys.sh init | issue' >&2; exit 2 ;;
esac
