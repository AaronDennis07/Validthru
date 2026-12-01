VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG     := github.com/AaronDennis07/Validthru/internal/version
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

export CGO_ENABLED := 0

.PHONY: all build server agent test race lint fmt vet run docker clean

all: lint test build

build: server agent

server:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/validthru ./cmd/validthru

agent:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/validthru-agent ./cmd/validthru-agent

test:
	go test ./...

race:
	CGO_ENABLED=1 go test -race ./...

fmt:
	gofmt -s -w .

vet:
	go vet ./...

lint: vet
	@test -z "$$(gofmt -s -l . | tee /dev/stderr)" || (echo "run 'make fmt'" && exit 1)
	@command -v staticcheck >/dev/null && staticcheck ./... || echo "staticcheck not installed; skipping"

run: server
	VALIDTHRU_LOG_LEVEL=debug ./bin/validthru -data-dir ./data

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t validthru:$(VERSION) --target server .
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) \
		-t validthru-agent:$(VERSION) --target agent .

clean:
	rm -rf bin dist
