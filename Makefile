MODULES = ./contracts/... ./apps/api/... ./apps/node/... ./apps/proxy/...
export GOTOOLCHAIN ?= go1.24.12

.PHONY: generate check test schema docs
generate:
	python3 tools/models.py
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
