APP_NAME := lazynft
VERSION  ?= 0.1.0
LDFLAGS  := -s -w -X main.Version=$(VERSION)
CMD_PKG  := ./cmd/lazynft

.PHONY: all build test clean cross

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o $(APP_NAME) $(CMD_PKG)

test:
	go test -race ./...

cross:
	@rm -rf dist && mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-linux-amd64    $(CMD_PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v3 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-linux-amd64_v3 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64            go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-linux-arm64    $(CMD_PKG)
	@ls -lh dist/

clean:
	rm -rf $(APP_NAME) dist/
