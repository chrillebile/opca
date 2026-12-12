GO ?= go
BINARY ?= bin/opca
STATIC_BINARY ?= bin/opca-static
PREFIX ?= /usr/local
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "v0.1.0")
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build build-static install test test-integration vet clean

build:
	@mkdir -p bin
	CGO_ENABLED=1 $(GO) build -ldflags="$(LDFLAGS)" -trimpath -o $(BINARY) ./cmd/opca

build-static:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -ldflags="$(LDFLAGS)" -trimpath -o $(STATIC_BINARY) ./cmd/opca

install: build
	install -d $(PREFIX)/bin
	install -m 0755 $(BINARY) $(PREFIX)/bin/opca

test:
	$(GO) test -v -race ./...

test-integration:
	$(GO) test -v -tags=integration ./test/integration/...

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
