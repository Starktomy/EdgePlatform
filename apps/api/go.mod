module edge.local/platform/apps/api

go 1.24.0

toolchain go1.24.12

require (
	edge.local/platform/contracts v0.0.0
	github.com/go-sql-driver/mysql v1.9.3
	golang.org/x/crypto v0.46.0
	google.golang.org/grpc v1.79.3
	google.golang.org/protobuf v1.36.11
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	golang.org/x/net v0.48.0 // indirect
	golang.org/x/sys v0.39.0 // indirect
	golang.org/x/text v0.32.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20251202230838-ff82c1b0f217 // indirect
)

replace edge.local/platform/contracts => ../../contracts
