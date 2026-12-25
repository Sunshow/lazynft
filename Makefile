APP_NAME := lazynft
VERSION  ?= 0.1.0
LDFLAGS  := -s -w -X main.Version=$(VERSION)
CMD_PKG  := ./cmd/lazynft

.PHONY: all build test clean cross deb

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

deb: cross
	@chmod +x scripts/build-deb.sh
	./scripts/build-deb.sh "$(VERSION)" "x86_64 baseline" "amd64" "dist/$(APP_NAME)-linux-amd64"    "dist/$(APP_NAME)_$(VERSION)_linux_amd64.deb"
	./scripts/build-deb.sh "$(VERSION)" "x86_64-v3"       "amd64" "dist/$(APP_NAME)-linux-amd64_v3" "dist/$(APP_NAME)_$(VERSION)_linux_amd64_v3.deb"
	./scripts/build-deb.sh "$(VERSION)" "arm64"           "arm64" "dist/$(APP_NAME)-linux-arm64"    "dist/$(APP_NAME)_$(VERSION)_linux_arm64.deb"
	@ls -lh dist/*.deb

clean:
	rm -rf $(APP_NAME) dist/
