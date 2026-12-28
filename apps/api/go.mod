module edge.local/platform/apps/api

go 1.27.5

require (
	edge.local/platform/contracts v0.0.0
	github.com/go-sql-driver/mysql v1.11.0
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/miekg/dns v1.1.68 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
)

replace edge.local/platform/contracts => ../../contracts
