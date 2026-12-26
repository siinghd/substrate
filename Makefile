.PHONY: all build bin dev test test-race vet lint vuln e2e spec-test guestd guestd-static \
	guestd-test guest-conformance sdk-test sdk-python sdk-typescript sdk-go mcp-test \
	conformance pg-test cell-test live-netns gvisor-test kvm-test bench templates-demo \
	install uninstall clean

all: bin guestd

# Stamped into every binary; see internal/version. The guest agent has no
# --version flag: noded recognises it by its Go build information.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null)
DATE    ?= $(shell git log -1 --format=%cI 2>/dev/null)
VERSION_PKG := github.com/substrate-sh/substrate/internal/version
LDFLAGS := -s -w \
	-X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).Commit=$(COMMIT) -X $(VERSION_PKG).Date=$(DATE)

# CGO_ENABLED=0 on the BUILD targets only.
#
# Nothing here needs cgo -- the sqlite driver is modernc.org/sqlite, pure Go --
# but the default CGO_ENABLED=1 links substrate-shim against the host's glibc.
# The kernel (gVisor) tier copies that binary into a TENANT-supplied rootfs,
# where a musl/distroless/scratch image has no matching loader, so the agent
# dies in ld.so and the host reports "guest agent never connected" 30s later.
#
# Deliberately NOT a top-level export: `go test -race` requires cgo.
GO_BUILD := CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)"

# Only checks that everything compiles. `make bin` writes the binaries.
build:
	CGO_ENABLED=0 go build ./...

# bin/ is what a node deploys. The installer refuses a file whose checksum is
# not listed.
bin:
	$(GO_BUILD) -o bin/substrate-shim ./cmd/shim
	$(GO_BUILD) -o bin/noded ./cmd/noded
	$(GO_BUILD) -o bin/cell ./cmd/cell
	$(GO_BUILD) -o bin/subctl ./cmd/subctl
	$(GO_BUILD) -o bin/templates-build ./cmd/templates-build
	$(MAKE) --no-print-directory bin/SHA256SUMS

.PHONY: bin/SHA256SUMS
bin/SHA256SUMS:
	cd bin && ls | grep -v '^SHA256SUMS$$' | xargs sha256sum > SHA256SUMS

# A node on loopback with the process tier (no isolation) and a demo template.
dev: bin
	tools/dev/run.sh

# Installs what `make bin` built; it does not build, so that no compiler runs as
# root. DESTDIR stages elsewhere, e.g. make install DESTDIR=$$PWD/staging
install:
	DESTDIR="$(DESTDIR)" deploy/install.sh $(INSTALL_FLAGS)

uninstall:
	DESTDIR="$(DESTDIR)" deploy/install.sh --uninstall $(INSTALL_FLAGS)

vet:
	go vet ./...

# go vet covers the ordinary build; the tagged files need a pass of their own.
lint: vet
	@test -z "$$(gofmt -l cmd internal bench deploy | tee /dev/stderr)"
	go vet -tags e2e,cell,kvm ./...
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

test:
	go test ./... -count=1 -timeout 600s

test-race:
	go test -race ./... -count=1 -timeout 1200s

e2e:
	go test ./internal/api -tags e2e -count=1 -timeout 300s

# The registered routes against docs/openapi.yaml. Part of `make test` too.
spec-test:
	go test ./internal/api -run OpenAPI -count=1 -timeout 300s

guestd:
	cargo build --release --manifest-path guestd/Cargo.toml

# The agent for hv images must not need a loader. The target comes from
# `rustup target add $$(uname -m)-unknown-linux-musl`.
GUESTD_TARGET ?= $(shell uname -m)-unknown-linux-musl
guestd-static:
	cargo build --release --locked --target $(GUESTD_TARGET) --manifest-path guestd/Cargo.toml
	install -D -m 0755 guestd/target/$(GUESTD_TARGET)/release/guestd bin/guestd
	$(MAKE) --no-print-directory bin/SHA256SUMS

guestd-test:
	cargo test --locked --manifest-path guestd/Cargo.toml

# One suite against both guest agents, the Go one and the Rust one. `make test`
# runs only the Go half.
guest-conformance:
	cargo build --release --locked --manifest-path guestd/Cargo.toml
	SUBSTRATE_GUESTD_BIN=$(CURDIR)/guestd/target/release/guestd \
		tools/ci/live-test.sh ./internal/vmm/conformance -timeout 400s

sdk-test: sdk-python sdk-typescript sdk-go

sdk-python:
	python3 sdk/python/test_sdk.py
	python3 sdk/python/test_package.py

sdk-typescript:
	cd sdk/typescript && npm ci --no-audit --no-fund --silent && npm run typecheck && npm test && npm run test:package

sdk-go:
	cd sdk/go && go test ./...

mcp-test:
	cd mcp && npm ci --no-audit --no-fund --silent && npm test && npm run test:package

# Every client against a real node. Needs `npm ci` in mcp/ first.
conformance: bin
	tools/conformance/run.sh

# Both need Docker, and the first also pg_dump and pg_restore of version 17 or
# later on PATH. One package at a time: they share a database, and a dump fails if
# another test drops its schema meanwhile.
pg-test:
	tools/ci/with-postgres.sh go test -p 1 ./internal/store ./internal/cell ./cmd/cell -count=1 -timeout 900s

cell-test:
	tools/ci/with-postgres.sh go test ./internal/cell/inttest -tags cell -count=1 -timeout 10m

# The live tests need root and start real sandboxes, so each has a -timeout of its
# own; the timeout-minutes of its CI job must leave room for it. They fail rather
# than skip when something they need is missing.
# Two tests upgrade runsc and need a second release of it. live-test.sh fails on a
# skip, so they are only chosen if SUBSTRATE_TEST_OTHER_RUNSC names one.
gvisor-test:
	sudo -E env PATH="$$PATH" tools/ci/live-test.sh $(if $(SUBSTRATE_TEST_OTHER_RUNSC),,-skip 'UpgradeOfRunsc|OldRunsc') \
		./internal/vmm/gvisor -run Live -timeout 30m

live-netns:
	sudo -E env PATH="$$PATH" tools/ci/live-test.sh ./internal/netns -run Live -timeout 10m

# The hv tier against real Firecracker. Needs /dev/kvm and the files named at the
# top of internal/vmm/firecracker/kvm_live_test.go. Run it on every host before
# setting driver.experimental_firecracker.
kvm-test:
	sudo -E env PATH="$$PATH" SUBSTRATE_KVM_REQUIRED=1 \
		tools/ci/live-test.sh ./internal/vmm/firecracker -tags kvm -run TestKVM -timeout 20m

bench:
	$(GO_BUILD) -o bin/phase0 ./bench/phase0

templates-demo:
	tools/rootfs/build-demo.sh tools/rootfs/demo-rootfs
	go run ./cmd/templates-build --name demo --dir tools/rootfs/demo-rootfs --dest tools/rootfs/out

clean:
	rm -rf bin
	cargo clean --manifest-path guestd/Cargo.toml 2>/dev/null || true
