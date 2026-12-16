.PHONY: check fmt vet test lint smoke vuln

check: fmt vet test

fmt:
	test -z "$$(gofmt -l *.go)"

vet:
	go vet ./...

test:
	go test -race -count=1 -coverprofile=coverage.out ./...

lint:
	golangci-lint run

smoke:
	bash scripts/traefik-smoke.sh

vuln:
	govulncheck ./...
