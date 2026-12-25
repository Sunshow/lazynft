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
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-linux-amd64       $(CMD_PKG)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-linux-arm64       $(CMD_PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-darwin-arm64      $(CMD_PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-darwin-amd64      $(CMD_PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-windows-amd64.exe $(CMD_PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP_NAME)-windows-arm64.exe $(CMD_PKG)
	@ls -lh dist/

clean:
	rm -rf $(APP_NAME) $(APP_NAME).exe dist/
