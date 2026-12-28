#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../contracts"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.24.12}"
export GOWORK=off
GOBIN="$(mktemp -d "${TMPDIR:-/tmp}/edge-proto.XXXXXXXX")"
export GOBIN
trap 'rm -f "$GOBIN"/{protoc-gen-go,protoc-gen-go-grpc}; rmdir "$GOBIN"' EXIT
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.11
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
export PATH="$GOBIN:$PATH"
python3 -m grpc_tools.protoc -Iproto --go_out=. --go_opt=module=edge.local/platform/contracts \
 --go-grpc_out=. --go-grpc_opt=module=edge.local/platform/contracts proto/*.proto
