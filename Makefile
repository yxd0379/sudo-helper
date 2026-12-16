DIST_DIR := dist
PREFIX ?= $(HOME)/.agents
UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/yxd0379/sudo-helper/pkg/version.Version=$(VERSION)

.PHONY: all build build-server build-local-client build-client build-darwin-touchid build-skill install-skill package-skill test clean

all: build

build: build-server build-client
ifeq ($(UNAME_S),Darwin)
	@$(MAKE) build-darwin-touchid
endif

build-server:
	@mkdir -p "$(DIST_DIR)"
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o "$(DIST_DIR)/sudo-helper-server-linux-amd64" ./cmd/sudo-helper-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o "$(DIST_DIR)/sudo-helper-server-linux-arm64" ./cmd/sudo-helper-server

build-local-client:
	@mkdir -p "$(DIST_DIR)"
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o "$(DIST_DIR)/sudo-helper" ./cmd/sudo-helper

build-client: build-local-client
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sudo-helper-darwin-arm64 ./cmd/sudo-helper
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sudo-helper-linux-amd64 ./cmd/sudo-helper
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/sudo-helper-windows-amd64.exe ./cmd/sudo-helper

build-darwin-touchid:
	@mkdir -p "$(DIST_DIR)"
	@set -eu; \
		signing_dir=$$(mktemp -d "$(DIST_DIR)/.approval-signing.XXXXXX"); \
		trap 'rm -rf "$$signing_dir"' EXIT; \
		CGO_ENABLED=1 go build -trimpath -buildmode=c-archive \
			-o "$$signing_dir/approval-signing.a" ./native/darwin-touchid/signing; \
		clang -fobjc-arc -O2 -Wall -Wextra -I "$$signing_dir" \
			-framework Foundation -framework LocalAuthentication -framework AppKit -framework Security \
			-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker native/darwin-touchid/Info.plist \
			-o "$$signing_dir/sudo-helper-touchid" native/darwin-touchid/main.m "$$signing_dir/approval-signing.a"; \
		codesign --force --sign - --options runtime --identifier com.sudohelper.touchid "$$signing_dir/sudo-helper-touchid"; \
		mv "$$signing_dir/sudo-helper-touchid" "$(DIST_DIR)/sudo-helper-touchid"

build-skill: build-local-client build-server
ifeq ($(UNAME_S),Darwin)
build-skill: build-darwin-touchid
endif

install-skill:
	sh scripts/install-skill.sh "$(PREFIX)/skills" "$(DIST_DIR)" "$(UNAME_S)"

package-skill: build-skill
	@set -eu; \
		case "$(UNAME_S)" in \
			Darwin) platform=darwin ;; \
			Linux) platform=linux ;; \
			*) printf 'Skill packaging requires macOS or Linux.\n' >&2; exit 1 ;; \
		esac; \
		case "$(UNAME_M)" in \
			arm64|aarch64) architecture=arm64 ;; \
			amd64|x86_64) architecture=amd64 ;; \
			*) printf 'Unsupported client architecture: %s\n' "$(UNAME_M)" >&2; exit 1 ;; \
		esac; \
		archive_name="sudo-helper-skill-$$platform-$$architecture.tar.gz"; \
		package_dir=$$(mktemp -d "$(DIST_DIR)/.skill-package.XXXXXX"); \
		trap 'rm -rf "$$package_dir"' EXIT; \
		sh scripts/install-skill.sh "$$package_dir" "$(DIST_DIR)" "$(UNAME_S)"; \
		COPYFILE_DISABLE=1 tar -czf "$$package_dir/$$archive_name" -C "$$package_dir" sudo-helper; \
		mv "$$package_dir/$$archive_name" "$(DIST_DIR)/$$archive_name"; \
		printf 'Built release asset %s/%s\n' "$(DIST_DIR)" "$$archive_name"

test:
	go test -v ./...

clean:
	rm -rf $(DIST_DIR)
