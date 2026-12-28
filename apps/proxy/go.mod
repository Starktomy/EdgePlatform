module edge.local/platform/apps/proxy

go 1.27.5

require (
	edge.local/platform/contracts v0.0.0
	golang.org/x/crypto v0.62.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
)

require (
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260921155816-b14227669459 // indirect
)

replace edge.local/platform/contracts => ../../contracts
