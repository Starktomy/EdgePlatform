#!/bin/sh
# Run inside the pinned Alpine Rust image on the target architecture.
set -eu
apk add --no-cache build-base cmake git linux-headers openssl-dev pkgconf protoc
target=$(rustc -vV | awk '/^host:/ {print $2}')
case "$target" in
    x86_64-unknown-linux-musl|aarch64-unknown-linux-musl) ;;
    *) echo "Expected a native musl toolchain, got $target" >&2; exit 1 ;;
esac

# Use Alpine's patched OpenSSL libraries, including on future host updates.
export RUSTFLAGS="-C target-feature=-crt-static"
export OPENSSL_NO_VENDOR=1
export CARGO_TARGET_DIR=/tmp/cdn-build
cargo build --release --locked --manifest-path apps/cdn/Cargo.toml --target "$target"
binary="$CARGO_TARGET_DIR/$target/release/edge-cdn"
readelf -l "$binary" | grep 'interpreter: /lib/ld-musl-'
ldd "$binary"
readelf -d "$binary" | grep -F '[libssl.so.3]'
# The listener has a default. Check that the binary reaches argument validation.
if usage=$("$binary" 2>&1); then
    echo "edge-cdn unexpectedly succeeded without arguments" >&2
    exit 1
fi
printf '%s\n' "$usage" | grep -F 'missing --machine' || {
    printf 'Unexpected edge-cdn startup error: %s\n' "$usage" >&2
    exit 1
}
install -Dm755 "$binary" dist/edge-cdn-musl
