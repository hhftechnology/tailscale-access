.PHONY: check fmt vet test lint smoke vuln

check: fmt vet test

fmt:
	files=$$(gofmt -l *.go) && test -z "$$files"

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
