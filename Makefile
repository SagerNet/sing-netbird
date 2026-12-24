.PHONY: test fmt lint lint_install proto

export GOTOOLCHAIN := local
unexport GOROOT

test:
	go test -race ./...

fmt:
	@golangci-lint fmt

lint:
	go mod tidy -diff
	GOOS=linux golangci-lint run ./...
	GOOS=android GOARCH=arm64 golangci-lint run ./...
	GOOS=windows golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...
	GOOS=freebsd golangci-lint run ./...

lint_install:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

proto:
	protoc -I internal/proto/management --go_out=internal/proto/management --go_opt=paths=source_relative --go-grpc_out=internal/proto/management --go-grpc_opt=paths=source_relative internal/proto/management/management.proto
	protoc -I internal/proto/signal --go_out=internal/proto/signal --go_opt=paths=source_relative --go-grpc_out=internal/proto/signal --go-grpc_opt=paths=source_relative internal/proto/signal/signalexchange.proto
