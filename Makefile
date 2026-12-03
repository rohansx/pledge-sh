GO ?= go
TEST_DB ?= postgres://pledge:pledge@127.0.0.1:5432/pledge_test?sslmode=disable

.PHONY: build test test-short test-db eval vet fmt clients image

build:
	$(GO) build -o bin/pledge ./cmd/pledge
	$(GO) build -o bin/kxproof ./cmd/kxproof

# Everything, including the tests that build and run real servers in Docker.
test:
	$(GO) test ./...

# No Docker and no network: parsers, policy, records, store, web.
test-short:
	$(GO) test -short ./...

# The store contract against a real PostgreSQL.
test-db:
	PLEDGE_TEST_DATABASE_URL='$(TEST_DB)' $(GO) test ./internal/store/

# The evaluation set, scored by the harness.
eval: build
	bin/pledge eval -min-pass-rate 0.8

vet:
	$(GO) vet ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)

fmt:
	gofmt -w .

# The pinned third-party TLS clients used for tests X1 and X2.
clients:
	docker build -t pledge/client-openssl35:1 clients/openssl35
	docker build -t pledge/client-openssl30:1 clients/openssl30

image:
	docker build -t pledge:0.1.0 .
