MODULES = ./contracts/... ./apps/api/... ./apps/node/... ./apps/proxy/...
export GOTOOLCHAIN ?= go1.27.5

.PHONY: generate proto check test schema docs web api-bundle api-bundle-smoke node-bundle node-bundle-smoke release-scripts-smoke backup-smoke key-rotation-smoke smtp-settings-smoke managed-control-smoke staff-browser-smoke dev dev-ha smoke integration browser portal-steering-smoke routing-integration routing-full-table
generate:
	python3 tools/models.py
proto:
	bash tools/proto.sh
check:
	python3 tools/check.py
	go vet -tags=with_utls,badlinkname $(MODULES)
	go test -tags=with_utls,badlinkname -ldflags=-checklinkname=0 $(MODULES)
test:
	go test -race -tags=with_utls,badlinkname -ldflags=-checklinkname=0 $(MODULES)
schema:
	bash tests/schema.sh
docs:
	python3 tools/handbook.py
web:
	npm --prefix apps/portal run build
	npm --prefix apps/console run build
api-bundle: web
	python3 tools/api_bundle.py
api-bundle-smoke: api-bundle
	python3 -u tests/api_bundle_smoke.py
.PHONY: onepanel-smoke
onepanel-smoke:
	bash tests/onepanel_smoke.sh
node-bundle:
	python3 tools/node_bundle.py
.PHONY: alpine-node-bundle alpine-node-smoke
alpine-node-bundle:
	mkdir -p dist
	docker run --rm -v "$(CURDIR):/src" -w /src \
		rust:1.94.1-alpine3.23@sha256:77237dd363a0b127bb5ef532c2d64c0deb380b738e43a9c4bdac73398d6d0a08 \
		sh tools/build-alpine-cdn.sh
	python3 tools/node_bundle.py --alpine-cdn dist/edge-cdn-musl
alpine-node-smoke: alpine-node-bundle
	python3 tests/openrc_launcher_test.py
	bash tests/alpine_node_ci.sh
node-bundle-smoke: node-bundle
	python3 -u tests/node_bundle_smoke.py
.PHONY: systemd-setup-smoke
systemd-setup-smoke: api-bundle node-bundle
	python3 -u tests/systemd_setup_smoke.py
release-scripts-smoke: api-bundle node-bundle
	bash tests/release_scripts_smoke.sh
backup-smoke:
	@set -eu; dir="$$(mktemp -d)"; trap 'rm -f "$$dir/edge-api"; rmdir "$$dir"' EXIT; \
	go build -o "$$dir/edge-api" ./apps/api/cmd/edge-api; \
	EDGE_API_BIN="$$dir/edge-api" python3 -u tests/backup_smoke.py
key-rotation-smoke smtp-settings-smoke managed-control-smoke staff-browser-smoke: web
	@set -eu; dir="$$(mktemp -d)"; trap 'rm -f "$$dir/edge-api"; rmdir "$$dir"' EXIT; \
	go build -o "$$dir/edge-api" ./apps/api/cmd/edge-api; \
	EDGE_API_BIN="$$dir/edge-api" python3 -u tests/$(subst -,_,$@).py
dev: web
	bash tools/dev.sh
dev-ha: web
	bash tools/dev.sh dev-ha
smoke: web
	bash tools/dev.sh smoke
browser: web
	bash tools/dev.sh browser
portal-steering-smoke:
	node tests/browser/cdn_steering.mjs
integration: schema smoke
	$(MAKE) api-db-test

.PHONY: api-db-test
api-db-test:
	@test -S "$${TEST_DB_SOCKET:?provide a disposable MariaDB socket}"
	EDGE_FLEET_TEST_SOCKET="$${TEST_DB_SOCKET}" IDENTITY_TEST_DB_SOCKET="$${TEST_DB_SOCKET}" \
	EDGE_ROUTING_TEST_SOCKET="$${TEST_DB_SOCKET}" EDGE_SUBSCRIPTION_TEST_SOCKET="$${TEST_DB_SOCKET}" \
	EDGE_COMMERCE_TEST_SOCKET="$${TEST_DB_SOCKET}" EDGE_CDN_TEST_SOCKET="$${TEST_DB_SOCKET}" \
	go test -count=1 -race -p=2 ./apps/api/...

SERVICE_TESTS = replica-smoke restore-smoke ingress-smoke database-restart-smoke database-failover-smoke node-restart-smoke routing-delivery-smoke

.PHONY: $(SERVICE_TESTS)
$(SERVICE_TESTS): web
	@set -eu; dir="$$(mktemp -d)"; \
	trap 'rm -f "$$dir/edge-api" "$$dir/edge-node" "$$dir/edge-router"; rmdir "$$dir"' EXIT; \
	go build -o "$$dir/edge-api" ./apps/api/cmd/edge-api; \
	go build -o "$$dir/edge-node" ./apps/node/cmd/edge-node; \
	if [ "$@" = routing-delivery-smoke ]; then \
		go build -o "$$dir/edge-router" ./apps/node/cmd/edge-router; \
		export EDGE_ROUTER_BIN="$$dir/edge-router"; \
	fi; \
	EDGE_API_BIN="$$dir/edge-api" EDGE_NODE_BIN="$$dir/edge-node" python3 -u tests/$(subst -,_,$@).py

routing-integration:
	@for tool in bird birdc ip unshare nsenter; do command -v "$$tool" >/dev/null || { echo "Missing $$tool" >&2; exit 1; }; done
	EDGE_ROUTING_NETNS_TEST=1 go test -count=1 -v ./apps/node/internal/routing -run '^(TestIsolated|TestBIRDParser)'

ROUTING_FULL_TABLE_COUNT ?= 1000000
routing-full-table:
	@for tool in bird birdc ip unshare nsenter; do command -v "$$tool" >/dev/null || { echo "Missing $$tool" >&2; exit 1; }; done
	EDGE_ROUTING_NETNS_TEST=1 EDGE_ROUTING_FULL_TABLE_COUNT=$(ROUTING_FULL_TABLE_COUNT) \
		go test -count=1 -v ./apps/node/internal/routing -run '^TestIsolatedFullTableRIBAndFIB$$'

CDN_MANIFEST = apps/cdn/Cargo.toml
CDN_TARGET = $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),apps/cdn/target)

.PHONY: cdn cdn-check cdn-fmt cdn-lint cdn-test cdn-smoke
cdn:
	cargo build --locked --manifest-path $(CDN_MANIFEST) --target-dir "$(CDN_TARGET)"
cdn-check: cdn-fmt cdn-lint cdn-test
cdn-fmt:
	cargo fmt --manifest-path $(CDN_MANIFEST) --check
cdn-lint:
	cargo clippy --locked --manifest-path $(CDN_MANIFEST) --all-targets -- -D warnings
cdn-test:
	cargo test --locked --manifest-path $(CDN_MANIFEST)
cdn-smoke: cdn web
	EDGE_CDN_BIN="$(abspath $(CDN_TARGET))/debug/edge-cdn" bash tests/cdn_netns.sh

.PHONY: proxy-egress-integration
proxy-egress-integration:
	bash tests/proxy_egress_integration.sh

.PHONY: xdp-check
# Requires Linux BPF test-run permissions. No interface is modified.
XDP_CLANG ?= clang
XDP_LIBS ?= -lbpf
xdp-check:
	@set -eu; ulimit -c 0; dir="$$(mktemp -d)"; \
	trap 'rm -f "$$dir/filter.o" "$$dir/test"; rmdir "$$dir"' EXIT; \
	$(XDP_CLANG) -Wall -Wextra -Werror -O2 -g -target bpfel $(CPPFLAGS) \
	  -I/usr/include/$$($(CC) -dumpmachine) -c apps/node/bpf/edge_filter.bpf.c -o "$$dir/filter.o"; \
	$(CC) -Wall -Wextra -Werror -O2 $(CPPFLAGS) apps/node/bpf/edge_filter_test.c $(XDP_LIBS) -o "$$dir/test"; \
	"$$dir/test" "$$dir/filter.o"
