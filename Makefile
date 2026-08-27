.PHONY: fmt test vet build run smoke verify
fmt:
	gofmt -w $$(find . -name '*.go')
test:
	go test -race ./...
vet:
	go vet ./...
build:
	go build ./...
run:
	go run ./cmd/server
smoke:
	./scripts/smoke.sh
verify: fmt test vet build
