BINARY_NAME=calvigil
BUILD_DIR=./bin
UNIT_PACKAGES=./internal/... ./cmd/... ./pkg/...
COVERAGE_FILE ?= coverage.out
GOVULNCHECK=go run golang.org/x/vuln/cmd/govulncheck@v1.11.0
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS=-ldflags "-X github.com/Calsoft-Pvt-Ltd/calvigil/cmd.version=$(VERSION)"

.PHONY: help build test regression audit test-unit test-coverage test-integration lint clean install run docker-build docker-smoke

## build: Build the binary
build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) .

## test: Run all tests (unit + integration)
test: test-unit test-integration

## regression: Run the complete scanner checks, including Chrome PDF rendering
regression: export CALVIGIL_TEST_PDF_CHROME=1
regression: lint audit test-coverage test-integration

## audit: Check the Go dependency graph and reachable code for known advisories
audit:
	go mod verify
	go mod tidy -diff
	$(GOVULNCHECK) ./...
	$(GOVULNCHECK) -scan module

## test-unit: Run unit tests only
test-unit:
	go test -v -race -count=1 $(UNIT_PACKAGES)

## test-coverage: Run race-enabled unit tests and enforce 80% statement coverage
test-coverage:
	go test -v -race -count=1 -coverprofile="$(COVERAGE_FILE)" -covermode=atomic $(UNIT_PACKAGES)
	@go tool cover -func="$(COVERAGE_FILE)" | awk '/^total:/ { print; ok = ($$NF + 0 >= 80) } END { if (!ok) { print "Expected at least 80% coverage"; exit 1 } }'

## test-integration: Build a disposable scanner and run CLI regressions
test-integration:
	go test -v -tags integration -timeout 10m -count=1 ./tests/integration/

## lint: Vet the scanner and its integration suite
lint:
	go vet -tags integration ./...

## clean: Remove build artifacts
clean:
	rm -rf $(BUILD_DIR)

## install: Install the binary to $GOPATH/bin
install:
	go install $(LDFLAGS) .

## run: Build and run with default args
run: build
	$(BUILD_DIR)/$(BINARY_NAME) scan .

## docker-build: Build the local Docker image
docker-build:
	docker build --build-arg VERSION=$(VERSION) -t calvigil:$(VERSION) -t calvigil:dev .

## docker-smoke: Build and smoke test the local Docker image
docker-smoke: docker-build
	docker run --rm calvigil:dev version

## help: Show this help
help:
	@echo "Available targets:"
	@grep -E '^## ' Makefile | sed 's/## /  /' | sort
