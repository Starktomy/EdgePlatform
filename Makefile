MODULES = ./contracts/... ./apps/api/... ./apps/node/... ./apps/proxy/...
export GOTOOLCHAIN ?= go1.24.12

.PHONY: generate proto check test schema docs web dev smoke integration browser
generate:
	python3 tools/models.py
proto:
	bash tools/proto.sh
check:
	python3 tools/check.py
	go vet $(MODULES)
	go test $(MODULES)
test:
	go test -race $(MODULES)
schema:
	bash tests/schema.sh
docs:
	python3 tools/handbook.py
web:
	npm --prefix apps/portal run build
	npm --prefix apps/console run build
dev: web
	bash tools/dev.sh
smoke: web
	bash tools/dev.sh smoke
browser: web
	bash tools/dev.sh browser
integration: schema smoke
	EDGE_FLEET_TEST_SOCKET="$${TEST_DB_SOCKET}" IDENTITY_TEST_DB_SOCKET="$${TEST_DB_SOCKET}" EDGE_COMMERCE_TEST_SOCKET="$${TEST_DB_SOCKET}" go test -count=1 -race ./apps/api/...
