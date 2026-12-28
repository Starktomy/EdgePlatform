module edge.local/platform/apps/api

go 1.24.0

toolchain go1.24.12

require (
	edge.local/platform/contracts v0.0.0
	github.com/go-sql-driver/mysql v1.9.3
	golang.org/x/crypto v0.40.0
)

require filippo.io/edwards25519 v1.1.0 // indirect

replace edge.local/platform/contracts => ../../contracts
